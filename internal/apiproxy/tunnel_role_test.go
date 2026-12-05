package apiproxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/access"
	"github.com/aurimasniekis/go-hallpass/internal/apirules"
	"github.com/aurimasniekis/go-hallpass/internal/inventory"
)

// twoProfiles opens one tunnel (the returned client) that uses both the auto-approved read profile and, after an
// approval, the write profile: two channels of two grants on one tunnel. It returns the write grant.
func (f *fx) twoProfiles() (*http.Client, *access.Grant) {
	f.t.Helper()
	c := f.client()
	if st, e := f.do(c, "GET", "/repos/acme/api", ""); st != 200 {
		f.t.Fatalf("read: %d %+v", st, e)
	}
	res, err := f.acc.CreateRequest(f.ctx, access.CreateRequestInput{AgentID: f.agentID, KeyID: f.keyID, ServerID: f.srv.ID,
		RoleID: f.write.ID, Reason: "label issues"})
	must(f.t, err)
	dec, err := f.acc.Decide(f.ctx, access.DecideInput{RequestID: res.Request.ID, Approve: true, Operator: f.approver, Channel: access.ChannelWeb})
	must(f.t, err)
	time.Sleep(candidateTTL + 100*time.Millisecond) // the tunnel's cached profile list expires
	if st, e := f.do(c, "POST", "/repos/acme/api/issues", `{}`); st != 200 {
		f.t.Fatalf("write: %d %+v", st, e)
	}
	return c, dec.Grant
}

// channelOf returns the state, close reason and close detail of the channel of a role's grant.
func (f *fx) channelOf(roleID string) (id, state, reason, detail string) {
	f.t.Helper()
	var r, d *string
	must(f.t, f.s.ReadDB().QueryRowContext(f.ctx, `SELECT id, state, close_reason, close_detail FROM ssh_channels WHERE role_id = ?
		ORDER BY opened_at DESC LIMIT 1`, roleID).Scan(&id, &state, &r, &d))
	if r != nil {
		reason = *r
	}
	if d != nil {
		detail = *d
	}
	return id, state, reason, detail
}

func (f *fx) waitState(roleID, want string) (id, reason, detail string) {
	f.t.Helper()
	for deadline := time.Now().Add(access.EnforcementBound); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if id, st, reason, detail := f.channelOf(roleID); st == want {
			return id, reason, detail
		}
	}
	id, st, _, _ := f.channelOf(roleID)
	f.t.Fatalf("channel %s of role %s is %s, want %s", id, roleID, st, want)
	return "", "", ""
}

// removeAPICapability drops the api capability of a role straight in the database and bumps its version, as an edit
// would (an API profile's edit cannot remove it), so the role cursor reports the change.
func (f *fx) removeAPICapability(roleID string) {
	f.t.Helper()
	must(f.t, f.s.W().Exec(f.ctx, `UPDATE server_roles SET capabilities_json = '["exec"]', version = version + 1, updated_at = ? WHERE id = ?`,
		time.Now().UnixMicro(), roleID))
}

// waitUpstreamPath returns once the fake upstream has received a request for path. The upstream records a request
// before it blocks, so this is the point where the request is in flight.
func (f *fx) waitUpstreamPath(path string) {
	f.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		f.mu.Lock()
		for _, s := range f.seen {
			if s.Path == path {
				f.mu.Unlock()
				return
			}
		}
		f.mu.Unlock()
		if time.Now().After(deadline) {
			f.t.Fatalf("the upstream never received %s", path)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// ADR-0067 item 9: when a role change fails one profile's channel, only that channel ends; the tunnel and the other
// profile's channel keep working.
func TestTunnelRoleChangeEndsOnlyThatProfilesChannel(t *testing.T) {
	f := newFx(t)
	c, _ := f.twoProfiles()
	readCh, _, _, _ := f.channelOf(f.read.ID)
	f.removeAPICapability(f.write.ID)

	id, reason, detail := f.waitState(f.write.ID, "closed")
	if reason != access.ReasonRoleChanged || detail != access.DetailCapabilityRemoved {
		t.Fatalf("write channel closed with %q / %q", reason, detail)
	}
	var data string
	must(t, f.s.ReadDB().QueryRowContext(f.ctx, `SELECT data_json FROM timeline_events WHERE channel_id = ? AND type = 'channel.exited'`, id).Scan(&data))
	if !strings.Contains(data, `"role_version":`) || !strings.Contains(data, `"detail":"capability_removed"`) {
		t.Fatalf("timeline event %s", data)
	}
	// The tunnel and the read profile's channel are untouched, and the write profile is no longer usable.
	if st, e := f.do(c, "GET", "/repos/acme/api", ""); st != 200 {
		t.Fatalf("read after the write profile's change: %d %+v", st, e)
	}
	if _, st, _, _ := f.channelOf(f.read.ID); st != "active" {
		t.Fatalf("read channel %s is %s", readCh, st)
	}
	n := f.upstreamCount()
	f.do(c, "POST", "/repos/acme/api/issues", `{}`)
	if f.upstreamCount() != n {
		t.Fatal("a write reached the API after its profile lost the api capability")
	}
}

// ADR-0067 item 9: a grant that ends now ends only its own tunnel channel (it used to end the whole tunnel).
func TestTunnelGrantEndEndsOnlyItsChannel(t *testing.T) {
	f := newFx(t)
	c, wg := f.twoProfiles()
	_, err := f.acc.RevokeGrant(f.ctx, f.approver, wg.ID, "done")
	must(t, err)
	_, reason, _ := f.waitState(f.write.ID, "closed")
	if reason != access.ReasonOperator {
		t.Fatalf("write channel closed with %q", reason)
	}
	if _, st, _, _ := f.channelOf(f.read.ID); st != "active" {
		t.Fatalf("read channel is %s", st)
	}
	// The same tunnel still serves the read profile.
	if st, e := f.do(c, "GET", "/repos/acme/api", ""); st != 200 {
		t.Fatalf("read on the same tunnel: %d %+v", st, e)
	}
}

// The requests in flight on a channel are cancelled when it ends, answered with the usual access-ended response.
func TestTunnelChannelEndCancelsItsRequests(t *testing.T) {
	f := newFx(t)
	c := f.client()
	if st, e := f.do(c, "GET", "/repos/acme/api", ""); st != 200 {
		t.Fatalf("read: %d %+v", st, e)
	}
	type out struct {
		st int
		e  apiErr
	}
	res := make(chan out, 1)
	go func() {
		st, e, _ := f.tryDo(c, "GET", "/hang", "")
		res <- out{st, e}
	}()
	f.waitUpstreamPath("/hang") // admitted and in flight at the fake upstream
	f.removeAPICapability(f.read.ID)
	select {
	case o := <-res:
		if o.st != http.StatusServiceUnavailable || o.e.HallPass.Code != "access_ended" {
			t.Fatalf("cancelled request: %d %+v", o.st, o.e)
		}
	case <-time.After(access.EnforcementBound):
		t.Fatal("the request in flight was not cancelled")
	}
}

// The transport can hand back a response after a request was canceled: it closes the upstream connection and then uses
// a response that raced the close, which an upstream that answers when it sees the cancellation produces (Go's
// persistConn.roundTrip). The agent still gets the cancellation, and nothing of that response. Before, the proxy
// forwarded its header, then aborted on the cut empty body before anything was sent: the agent saw the connection
// close without a response (EOF), and an idempotent request was retried on a new tunnel (release gate, v0.11.0).
func TestTunnelChannelEndResponseRacingCancel(t *testing.T) {
	f := newFx(t)
	f.proxy.upstream = respondAfterCancel{f.proxy.transport}
	c := f.client()
	if st, e := f.do(c, "GET", "/repos/acme/api", ""); st != 200 {
		t.Fatalf("read: %d %+v", st, e)
	}
	type out struct {
		st   int
		e    apiErr
		body string
		err  error
	}
	res := make(chan out, 1)
	go func() {
		req, err := http.NewRequest(http.MethodGet, "https://"+apiHost+"/hang", nil)
		if err != nil {
			res <- out{err: err}
			return
		}
		resp, err := c.Do(req)
		if err != nil {
			res <- out{err: err}
			return
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		o := out{st: resp.StatusCode, body: string(b), err: err}
		_ = json.Unmarshal(b, &o.e)
		res <- o
	}()
	f.waitUpstreamPath("/hang")
	f.removeAPICapability(f.read.ID)
	select {
	case o := <-res:
		if o.err != nil {
			t.Fatalf("cancelled request: %v", o.err)
		}
		if o.st != http.StatusServiceUnavailable || o.e.HallPass.Code != "access_ended" {
			t.Fatalf("cancelled request: %d %q", o.st, o.body)
		}
	case <-time.After(access.EnforcementBound):
		t.Fatal("the request in flight was not cancelled")
	}
}

// respondAfterCancel returns the fake upstream's answer to a canceled /hang (an empty 200) once its request was
// canceled, as the transport does when that answer races the connection close.
type respondAfterCancel struct{ rt http.RoundTripper }

func (c respondAfterCancel) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := c.rt.RoundTrip(r)
	if err != nil && r.URL.Path == "/hang" && r.Context().Err() != nil {
		return &http.Response{StatusCode: http.StatusOK, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, //nolint:nilerr // what the transport does
			Header: http.Header{}, ContentLength: 0, Body: http.NoBody, Request: r}, nil
	}
	return resp, err
}

// A response whose header came before the channel ended, and whose body the transport still hands over after the
// cancellation (buffered data, then a clean end), is cut where the channel ended: the agent gets the header and a
// broken body without the late data, on the same tunnel, never a connection closed before any response.
func TestTunnelChannelEndCutsBodyHandedOverAfterCancel(t *testing.T) {
	f := newFx(t)
	inFlight := make(chan struct{})
	f.proxy.upstream = rtFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/slow" {
			return f.proxy.transport.RoundTrip(r)
		}
		close(inFlight)
		return &http.Response{StatusCode: http.StatusOK, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
			Header: http.Header{"Content-Type": {"application/json"}}, ContentLength: -1,
			Body: io.NopCloser(&lateBody{ctx: r.Context()}), Request: r}, nil
	})
	var dials atomic.Int32
	c := f.client()
	tr := c.Transport.(*http.Transport)
	dial := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		return dial(ctx, network, addr)
	}
	if st, e := f.do(c, "GET", "/repos/acme/api", ""); st != 200 {
		t.Fatalf("read: %d %+v", st, e)
	}
	type out struct {
		st   int
		body string
		err  error
	}
	res := make(chan out, 1)
	go func() {
		req, err := http.NewRequest(http.MethodGet, "https://"+apiHost+"/slow", nil)
		if err != nil {
			res <- out{err: err}
			return
		}
		resp, err := c.Do(req)
		if err != nil {
			res <- out{err: err}
			return
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		res <- out{st: resp.StatusCode, body: string(b), err: err}
	}()
	select {
	case <-inFlight:
	case <-time.After(10 * time.Second):
		t.Fatal("the request never reached the upstream")
	}
	f.removeAPICapability(f.read.ID)
	select {
	case o := <-res:
		if o.st != http.StatusOK || !errors.Is(o.err, io.ErrUnexpectedEOF) || strings.Contains(o.body, "late") {
			t.Fatalf("cut response: %d %q %v, want 200 with a broken body and no late data", o.st, o.body, o.err)
		}
	case <-time.After(access.EnforcementBound):
		t.Fatal("the response in flight was not cut")
	}
	if n := dials.Load(); n != 1 {
		t.Fatalf("%d tunnels, want one (the request was retried)", n)
	}
}

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// lateBody blocks until its request is canceled, then yields data and a clean end, as a transport's buffered body can.
type lateBody struct {
	ctx  context.Context
	done bool
}

func (b *lateBody) Read(p []byte) (int, error) {
	if b.done {
		return 0, io.EOF
	}
	<-b.ctx.Done()
	b.done = true
	return copy(p, `{"late":true}`), nil
}

// A role edit reaches the tunnel's next request at once: the enforcer drops the tunnel's cached profiles on role.changed
// instead of letting them live for candidateTTL.
func TestTunnelRoleChangeDropsCandidateCache(t *testing.T) {
	f := newFx(t)
	c := f.client()
	if st, e := f.do(c, "GET", "/repos/acme/api", ""); st != 200 {
		t.Fatalf("read: %d %+v", st, e)
	}
	_, err := f.inv.UpdateRole(f.ctx, admin, f.read.ID, inventory.RoleInput{Version: f.read.Version, API: &inventory.APIRules{Rules: []apirules.Rule{
		{Effect: apirules.Allow, Methods: []string{"GET"}, Paths: []string{"/zen"}}}}})
	must(t, err)
	// Far sooner than candidateTTL: the cache was dropped, not expired.
	deadline := time.Now().Add(candidateTTL / 2)
	for {
		st, e := f.do(c, "GET", "/repos/acme/api", "")
		if st == http.StatusForbidden && e.HallPass.Code == "rule" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the edited rules were not applied within %s: %d %+v", candidateTTL/2, st, e)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// R-19 (d): a host removed from the API target is refused on the next request within candidateTTL, on a tunnel that
// was opened while the host was covered.
func TestTunnelRefusesRemovedAPIHost(t *testing.T) {
	f := newFx(t)
	c := f.client()
	if st, e := f.do(c, "GET", "/repos/acme/api", ""); st != 200 {
		t.Fatalf("read: %d %+v", st, e)
	}
	_, err := f.inv.UpdateServer(f.ctx, admin, f.srv.ID, inventory.ServerInput{Version: f.srv.Version,
		API: &inventory.APITarget{Hosts: []string{"other.example.com"}}})
	must(t, err)
	deadline := time.Now().Add(candidateTTL + 500*time.Millisecond)
	for {
		st, e := f.do(c, "GET", "/repos/acme/api", "")
		if st == http.StatusForbidden && e.HallPass.Code == "not_permitted" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the removed host was still served after %s: %d %+v", candidateTTL+500*time.Millisecond, st, e)
		}
		time.Sleep(50 * time.Millisecond)
	}
	n := f.upstreamCount() // requests before the cached profiles expired may have been served
	if st, _ := f.do(c, "GET", "/repos/acme/api", ""); st != http.StatusForbidden || f.upstreamCount() != n {
		t.Fatalf("a request for the removed host reached the API (status %d)", st)
	}
}

// The same predicate refuses a disabled target.
func TestCoversHost(t *testing.T) {
	srv := &inventory.Server{Kind: inventory.KindAPI, Enabled: true, API: &inventory.APITarget{Hosts: []string{apiHost}}}
	if !coversHost(srv, apiHost) || coversHost(srv, "other.example.com") {
		t.Fatal("host match")
	}
	srv.Enabled = false
	if coversHost(srv, apiHost) {
		t.Fatal("a disabled target covers a host")
	}
	srv.Enabled, srv.Kind = true, inventory.KindSSH
	if coversHost(srv, apiHost) {
		t.Fatal("a non-API target covers a host")
	}
}

// A response cut mid-body by the channel's end reaches the agent as a broken stream (unexpected EOF), never as a body
// that ends cleanly, and the timeline records the abort instead of a complete response.
func TestTunnelChannelEndAbortsStreamingResponse(t *testing.T) {
	newFx(t).cutStream()
}

// The transport acts on a cancellation asynchronously: an upstream that ends its stream when it sees the request
// canceled can get a clean end of the body through before its connection is closed (the cancellation closes it with a
// TLS close_notify first). A body that ends after its channel ended is still a cut: the agent sees a broken stream and
// the timeline records the abort, never a complete response.
func TestTunnelCutResponseEndingCleanlyUpstreamStaysCut(t *testing.T) {
	f := newFx(t)
	f.proxy.upstream = cleanEndOnCancel{f.proxy.transport}
	f.cutStream()
}

// cleanEndOnCancel makes the /stream body end with io.EOF once its request is canceled, as the race above does.
type cleanEndOnCancel struct{ rt http.RoundTripper }

func (c cleanEndOnCancel) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := c.rt.RoundTrip(r)
	if err == nil && r.URL.Path == "/stream" {
		resp.Body = &endOnCancelBody{ReadCloser: resp.Body, ctx: r.Context()}
	}
	return resp, err
}

type endOnCancelBody struct {
	io.ReadCloser
	ctx  context.Context
	read int
}

func (b *endOnCancelBody) Read(p []byte) (int, error) {
	if b.read < len("data: one\n\n") {
		n, err := b.ReadCloser.Read(p)
		b.read += n
		return n, err
	}
	<-b.ctx.Done()
	return 0, io.EOF
}

// cutStream reads the first event of a streamed response, ends the read channel, and checks that the agent sees a
// broken stream and the timeline an aborted request.
func (f *fx) cutStream() {
	t := f.t
	t.Helper()
	c := f.client()
	if st, e := f.do(c, "GET", "/repos/acme/api", ""); st != 200 {
		t.Fatalf("read: %d %+v", st, e)
	}
	req, err := http.NewRequest(http.MethodGet, "https://"+apiHost+"/stream", nil)
	must(t, err)
	resp, err := c.Do(req)
	must(t, err)
	defer resp.Body.Close()
	buf := make([]byte, len("data: one\n\n"))
	if _, err := io.ReadFull(resp.Body, buf); err != nil || string(buf) != "data: one\n\n" {
		t.Fatalf("first chunk %q: %v", buf, err)
	}
	f.removeAPICapability(f.read.ID)
	done := make(chan error, 1)
	go func() { _, err := io.ReadAll(resp.Body); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("the cut stream ended with %v, want unexpected EOF", err)
		}
	case <-time.After(access.EnforcementBound):
		t.Fatal("the streaming response was not cut")
	}
	var data string
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		err := f.s.ReadDB().QueryRowContext(f.ctx, `SELECT data_json FROM timeline_events WHERE type = 'api.request'
			AND json_extract(data_json, '$.aborted') = 1 AND json_extract(data_json, '$.path') LIKE '%stream%'`).Scan(&data)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no aborted api.request in the timeline: %v", err)
		}
	}
}

// A response cut mid-body closes the tunnel's connection: the channels of the other profiles end with the tunnel-level
// reason response_aborted, not client_closed (ADR-0067 item 9).
func TestTunnelAbortedResponseRecordsReasonForOtherChannels(t *testing.T) {
	f := newFx(t)
	c, _ := f.twoProfiles()
	req, err := http.NewRequest(http.MethodGet, "https://"+apiHost+"/stream", nil)
	must(t, err)
	resp, err := c.Do(req)
	must(t, err)
	defer resp.Body.Close()
	buf := make([]byte, len("data: one\n\n"))
	_, err = io.ReadFull(resp.Body, buf)
	must(t, err)
	f.removeAPICapability(f.read.ID) // ends the read channel, which cuts the streamed response
	if _, err := io.ReadAll(resp.Body); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("the cut stream ended with %v, want unexpected EOF", err)
	}
	_, reason, _ := f.waitState(f.write.ID, "closed")
	if reason != access.ReasonResponseAborted {
		t.Fatalf("the other profile's channel closed with %q, want %q", reason, access.ReasonResponseAborted)
	}
}

// An agent that leaves mid-stream cancels the request and fails the upstream read, but it closed the connection itself:
// every channel stays client_closed, not response_aborted.
func TestTunnelAgentLeavingMidStreamStaysClientClosed(t *testing.T) {
	f := newFx(t)
	c, _ := f.twoProfiles()
	req, err := http.NewRequest(http.MethodGet, "https://"+apiHost+"/stream", nil)
	must(t, err)
	resp, err := c.Do(req)
	must(t, err)
	buf := make([]byte, len("data: one\n\n"))
	_, err = io.ReadFull(resp.Body, buf)
	must(t, err)
	must(t, resp.Body.Close())
	c.CloseIdleConnections()
	for _, id := range []string{f.read.ID, f.write.ID} {
		if _, reason, _ := f.waitState(id, "closed"); reason != "client_closed" {
			t.Fatalf("channel of role %s closed with %q, want client_closed", id, reason)
		}
	}
}

// A role list read before a drop must not be cached after it (a fill racing role.changed).
func TestCandidatesFillDoesNotOutliveDrop(t *testing.T) {
	f := newFx(t)
	tn := &tunnel{p: f.proxy, cl: Client{AgentID: f.agentID, KeyID: f.keyID, ConnectionID: f.connID}, srv: f.srv, host: apiHost}
	tn.ctx, tn.cancel = context.WithCancel(f.ctx)
	dropped := false
	tn.p.o.Clock = dropClock{tn: tn, once: &dropped}
	if _, err := tn.candidates(f.ctx, true); err != nil {
		t.Fatal(err)
	}
	if !dropped {
		t.Fatal("the drop did not run")
	}
	tn.mu.Lock()
	defer tn.mu.Unlock()
	if tn.cands != nil {
		t.Fatalf("a profile list read before the drop was cached after it: %d entries", len(tn.cands))
	}
}

// dropClock drops the tunnel's candidates the first time it is read: after the fill began, before it stores.
type dropClock struct {
	tn   *tunnel
	once *bool
}

func (c dropClock) Now() time.Time {
	if !*c.once {
		*c.once = true
		c.tn.dropCandidates()
	}
	return time.Now()
}
