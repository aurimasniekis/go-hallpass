package upstream

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/http/httpguts"

	"github.com/aurimasniekis/go-hallpass/internal/gitproto"
)

const (
	maxAuthStdout  = 64 << 10
	maxAuthStderr  = 4 << 10
	maxHeaders     = 32
	maxHeaderBytes = 16 << 10
	maxLifetime    = 366 * 24 * time.Hour
	renewMargin    = 30 * time.Second
)

// Runner runs a command on the git host over the profile's SSH connection (a new session on the existing connection
// in production; T4 plugs it in). The command is a complete shell command line.
type Runner interface {
	// Run runs command, copying its stdout and stderr to the writers. exitStatus is the command's exit status when it
	// ran to completion; err is non-nil when it could not be started or did not exit normally. The writers are
	// bounded: a write error must end the command with an error.
	Run(ctx context.Context, command string, stdout, stderr io.Writer) (exitStatus int, err error)
}

// capWriter collects up to max bytes; a write beyond that fails with errOverflow.
type capWriter struct {
	buf bytes.Buffer
	max int
}

func (w *capWriter) Write(p []byte) (int, error) {
	room := w.max - w.buf.Len()
	if len(p) > room {
		w.buf.Write(p[:max(room, 0)])
		return max(room, 0), errOverflow
	}
	return w.buf.Write(p)
}

// target is a URL with the headers the host issued for it.
type target struct {
	url    *url.URL
	host   string
	header http.Header
	// expires is the end of the URL's (or token's) life; zero when the host stated none.
	expires time.Time
}

// expiring reports whether t must be renewed before use at now.
func (t *target) expiring(now time.Time) bool {
	return !t.expires.IsZero() && !now.Add(renewMargin).Before(t.expires)
}

// authResponse is the JSON answer of git-lfs-authenticate (and the shape of a batch action).
type authResponse struct {
	Href      string            `json:"href"`
	Header    map[string]string `json:"header"`
	ExpiresIn int64             `json:"expires_in"`
	ExpiresAt string            `json:"expires_at"`
}

// target checks the href and headers and computes the expiry relative to now.
func (p urlPolicy) target(a authResponse, now time.Time) (*target, error) {
	u, host, err := p.parse(a.Href)
	if err != nil {
		return nil, err
	}
	h, err := issuedHeader(a.Header)
	if err != nil {
		return nil, err
	}
	t := &target{url: u, host: host, header: h}
	if a.ExpiresIn != 0 {
		d := time.Duration(max(min(a.ExpiresIn, int64(maxLifetime/time.Second)), -1)) * time.Second
		t.expires = now.Add(d)
	}
	if a.ExpiresAt != "" {
		at, err := time.Parse(time.RFC3339, a.ExpiresAt)
		if err != nil {
			return nil, fail(502, nil, "the git host sent an invalid LFS expiry time")
		}
		if at.After(now.Add(maxLifetime)) {
			at = now.Add(maxLifetime)
		}
		if t.expires.IsZero() || at.Before(t.expires) {
			t.expires = at
		}
	}
	return t, nil
}

// dropped are headers the host may not set: framing, hop-by-hop and proxy headers. They are left out silently.
var dropped = map[string]bool{
	"Host": true, "Content-Length": true, "Transfer-Encoding": true, "Connection": true, "Keep-Alive": true,
	"Proxy-Connection": true, "Proxy-Authorization": true, "Proxy-Authenticate": true, "Te": true, "Trailer": true,
	"Upgrade": true, "Expect": true, "Referer": true,
}

// issuedHeader validates host-issued headers (bounded count and size, valid names and values).
func issuedHeader(m map[string]string) (http.Header, error) {
	if len(m) > maxHeaders {
		return nil, fail(502, nil, "the git host sent too many LFS headers")
	}
	h := make(http.Header, len(m))
	total := 0
	for k, v := range m {
		total += len(k) + len(v)
		if total > maxHeaderBytes || !httpguts.ValidHeaderFieldName(k) || !httpguts.ValidHeaderFieldValue(v) {
			return nil, fail(502, nil, "the git host sent an invalid LFS header")
		}
		ck := http.CanonicalHeaderKey(k)
		if dropped[ck] {
			continue
		}
		h.Set(ck, v)
	}
	return h, nil
}

// authenticate runs git-lfs-authenticate on the host for the client's path and operation.
func (c *Client) authenticate(ctx context.Context) (*target, error) {
	ctx, cancel := context.WithTimeout(ctx, c.o.RequestTimeout)
	defer cancel()
	cmd := "git-lfs-authenticate " + gitproto.Quote(c.o.Path) + " " + string(c.o.Operation)
	stdout, stderr := &capWriter{max: maxAuthStdout}, &capWriter{max: maxAuthStderr}
	status, err := c.o.Runner.Run(ctx, cmd, stdout, stderr)
	if err != nil {
		return nil, fail(502, err, "git-lfs-authenticate could not run on the git host")
	}
	if status != 0 {
		if badPermissions(stderr.buf.Bytes()) {
			return nil, fail(403, nil, "the git host does not allow this key to %s LFS objects", c.o.Operation)
		}
		return nil, fail(502, nil, "git-lfs-authenticate failed on the git host (exit status %d)", status)
	}
	var a authResponse
	if err := json.Unmarshal(stdout.buf.Bytes(), &a); err != nil {
		return nil, fail(502, nil, "git-lfs-authenticate answered invalid JSON")
	}
	return c.policy.target(a, c.o.Clock.Now())
}

// badPermissions recognises the host's refusal for a key that may not do the operation (observed on GitHub, T0:
// exit 1, {"auth_status":"bad_permissions",...} on stderr). The host's text is not passed on.
func badPermissions(stderr []byte) bool {
	var v struct {
		AuthStatus string `json:"auth_status"`
	}
	if i := bytes.IndexByte(stderr, '{'); i >= 0 {
		dec := json.NewDecoder(bytes.NewReader(stderr[i:]))
		if dec.Decode(&v) == nil && v.AuthStatus == "bad_permissions" {
			return true
		}
	}
	return strings.Contains(string(stderr), `"bad_permissions"`)
}

// token returns the current host token, authenticating when there is none, it is about to expire, or force is set.
func (c *Client) token(ctx context.Context, force bool) (*target, error) {
	c.mu.Lock()
	t := c.tok
	c.mu.Unlock()
	if t != nil && !force && !t.expiring(c.o.Clock.Now()) {
		return t, nil
	}
	t, err := c.authenticate(ctx)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.tok = t
	c.mu.Unlock()
	return t, nil
}

// errOverflow ends a command whose output exceeds its bound.
var errOverflow = errors.New("output limit exceeded")
