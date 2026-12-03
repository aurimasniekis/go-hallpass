package upstream

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"github.com/aurimasniekis/go-hallpass/internal/gitproto/lfs"
)

const (
	maxURLLen = 8 << 10
	// maxRedirects bounds the redirects of one request (§3.2).
	maxRedirects = 3
)

var hostnameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// errBadURL is the cause of a URL that is not https/443 with a host name.
var errBadURL = errors.New("the git host sent an LFS URL that is not https on port 443 with a host name")

// urlPolicy checks URLs chosen by the git host. hosts are lower-case exact names or "*.domain" patterns; empty
// means any host name (the egress guard still applies at dial time).
type urlPolicy struct {
	hosts []string
}

// newURLPolicy validates the lfs.hosts patterns.
func newURLPolicy(hosts []string) (urlPolicy, error) {
	p := urlPolicy{}
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		name := strings.TrimPrefix(h, "*.")
		if !validHostname(name) {
			return urlPolicy{}, fmt.Errorf("lfs host %q: not a host name or *.domain pattern", h)
		}
		p.hosts = append(p.hosts, h)
	}
	return p, nil
}

// ValidateHosts checks lfs.hosts patterns (exact host names or "*.domain") the way a Client reads them, so a
// configuration can be refused when it is saved rather than when a channel opens.
func ValidateHosts(hosts []string) error {
	_, err := newURLPolicy(hosts)
	return err
}

// validHostname accepts a lower-case DNS name with at least two labels whose last label is not numeric (so no
// spelling of an IPv4 address passes), and not localhost.
func validHostname(h string) bool {
	if len(h) > 253 || !hostnameRE.MatchString(h) {
		return false
	}
	last := h[strings.LastIndexByte(h, '.')+1:]
	if strings.Trim(last, "0123456789") == "" || strings.HasPrefix(last, "0x") {
		return false
	}
	return h != "localhost" && !strings.HasSuffix(h, ".localhost")
}

// allowed reports whether host matches the policy's host list.
func (p urlPolicy) allowed(host string) bool {
	if len(p.hosts) == 0 {
		return true
	}
	for _, h := range p.hosts {
		if suffix, ok := strings.CutPrefix(h, "*."); ok {
			if strings.HasSuffix(host, "."+suffix) {
				return true
			}
		} else if host == h {
			return true
		}
	}
	return false
}

// parse checks a URL from the git host and returns it normalised (lower-case host without port, no fragment) with
// its host name. The error is an upstreamError: 502 for a malformed URL, 403 naming the host when the host is not
// in the list.
func (p urlPolicy) parse(raw string) (*url.URL, string, error) {
	if len(raw) > maxURLLen {
		return nil, "", fail(502, nil, "%s", errBadURL)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, "", fail(502, nil, "%s", errBadURL)
	}
	host, err := p.check(u)
	if err != nil {
		return nil, "", err
	}
	u.Host = host
	u.Fragment, u.RawFragment = "", ""
	return u, host, nil
}

// check validates u (also used for redirect targets) and returns its host name.
func (p urlPolicy) check(u *url.URL) (string, error) {
	bad := fail(502, nil, "%s", errBadURL)
	if u == nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || strings.HasPrefix(u.Host, "[") {
		return "", bad
	}
	host, port := u.Hostname(), u.Port()
	if port != "" && port != "443" {
		return "", bad
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", bad
	}
	host = strings.ToLower(host)
	if !validHostname(host) {
		return "", bad
	}
	if !p.allowed(host) {
		return "", &upstreamError{status: lfs.NewStatusError(403, "LFS host %s is not in the git remote's lfs.hosts", host), host: host}
	}
	return host, nil
}
