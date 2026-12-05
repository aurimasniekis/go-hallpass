// Package egress restricts outbound destination connections (HP-SRV-009, ADR-0021).
//
// A destination may be dialed only when every address its name resolves to lies inside the operator's
// allow ranges and outside the default-denied special ranges (loopback, link-local, metadata, multicast, …) unless
// a special range is explicitly re-allowed. The connection goes to the validated IP, so a second DNS answer cannot
// redirect it (no DNS rebinding), and the dialer re-checks the peer address at connect time.
//
// The allow lists can be replaced at run time (ADR-0069 §3): a Guard keeps its identity, and its ranges live in an
// immutable policy behind an atomic pointer that Replace swaps. Every check loads the pointer once, so it sees exactly
// one policy. Dial re-checks the peer against the current policy after the connection is established, and a guard
// built WithTracking keeps the set of its open connections so that Replace (through Sweep) closes those whose peer the
// new policy denies.
package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ErrDenied is returned when a destination is outside the egress policy.
var ErrDenied = errors.New("destination not permitted by egress policy")

// DefaultDenied are special-purpose ranges never dialed unless listed in allow_special_cidrs.
var DefaultDenied = mustPrefixes(
	"0.0.0.0/8",          // "this" network
	"127.0.0.0/8",        // loopback
	"169.254.0.0/16",     // link-local, includes cloud metadata 169.254.169.254
	"100.100.100.200/32", // Alibaba Cloud metadata
	"224.0.0.0/4",        // multicast
	"240.0.0.0/4",        // reserved, includes broadcast
	"::/128",             // unspecified
	"::1/128",            // loopback
	"fe80::/10",          // link-local
	"ff00::/8",           // multicast
	"fd00:ec2::254/128",  // AWS IPv6 metadata
	"64:ff9b::/96",       // NAT64 well-known prefix (can reach arbitrary IPv4)
	"2002::/16",          // 6to4 (embeds arbitrary IPv4)
	"64:ff9b:1::/48",     // local-use NAT64 (RFC 8215, can reach arbitrary IPv4)
	"2001::/32",          // Teredo (embeds arbitrary IPv4)
)

// PrivateRanges are also denied for public-only guards (NewPublic): private networks, shared address space and
// benchmarking ranges, so a public API host name that resolves inside the network is refused.
var PrivateRanges = mustPrefixes(
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"100.64.0.0/10", // shared address space (CGNAT, Tailscale)
	"198.18.0.0/15", // benchmarking
	"192.0.0.0/24",  // IETF protocol assignments
	"fc00::/7",      // unique local
	"fec0::/10",     // deprecated site-local
)

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// Resolver resolves host names (net.DefaultResolver in production).
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// policy is one immutable set of ranges. It is never modified after it is published, so a reader that loaded the
// pointer once sees a consistent policy for the rest of its call.
type policy struct {
	allow      []netip.Prefix
	special    []netip.Prefix
	denied     []netip.Prefix // DefaultDenied, plus PrivateRanges for NewPublic; fixed for the guard's lifetime
	generation uint64         // 1 for the constructor's policy, incremented by every Replace
}

// Guard enforces the egress policy.
type Guard struct {
	pol      atomic.Pointer[policy]
	denied   []netip.Prefix
	resolver Resolver
	timeout  time.Duration

	replaceMu sync.Mutex // serialises Replace

	// tracked is set by WithTracking. mu guards conns: Dial's register step and Sweep's read of the set both take it,
	// which is what the ordering argument of ADR-0069 §3 relies on.
	tracked bool
	mu      sync.Mutex
	conns   map[*trackedConn]struct{}

	hook func(ctx context.Context, s stage, gen uint64) // test hook; nil in production
}

// stage names the points of Dial where the test hook runs.
type stage int

const (
	stageStart      stage = iota // policy loaded at the start of Dial (gen = starting policy)
	stageControl                 // inside the dialer's Control hook (gen = the policy it checks against)
	stageDialed                  // DialContext returned a connection, before register and the re-check
	stageRegistered              // after register (tracked guards), before the re-check
	stageChecked                 // the re-check passed (gen = the policy it used), just before Dial returns
)

func (g *Guard) at(ctx context.Context, s stage, gen uint64) {
	if g.hook != nil {
		g.hook(ctx, s, gen)
	}
}

// Option configures a guard.
type Option func(*Guard)

// WithTracking makes the guard keep the set of connections Dial returned and has not seen closed, so Sweep (and
// Replace) can close those whose peer a new policy denies. It is meant for the public guards (NewPublic) behind HTTP
// clients, whose pooled connections nothing else would close. The egress guard for SSH destinations stays untracked:
// its connections end through the enforcer (ADR-0069 §3).
func WithTracking() Option {
	return func(g *Guard) { g.tracked = true }
}

// New builds a guard from CIDR strings.
func New(allowCIDRs, allowSpecial []string, r Resolver, dialTimeout time.Duration, opts ...Option) (*Guard, error) {
	return newGuard(allowCIDRs, allowSpecial, DefaultDenied, r, dialTimeout, opts)
}

// NewPublic builds a guard that also denies PrivateRanges unless allowSpecial re-allows them (API hosts, ADR-0060).
func NewPublic(allowCIDRs, allowSpecial []string, r Resolver, dialTimeout time.Duration, opts ...Option) (*Guard, error) {
	return newGuard(allowCIDRs, allowSpecial, append(slices.Clone(DefaultDenied), PrivateRanges...), r, dialTimeout, opts)
}

func newGuard(allowCIDRs, allowSpecial []string, denied []netip.Prefix, r Resolver, dialTimeout time.Duration, opts []Option) (*Guard, error) {
	g := &Guard{resolver: r, timeout: dialTimeout, denied: denied}
	if g.resolver == nil {
		g.resolver = net.DefaultResolver
	}
	if g.timeout <= 0 {
		g.timeout = 10 * time.Second
	}
	for _, o := range opts {
		o(g)
	}
	if g.tracked {
		g.conns = make(map[*trackedConn]struct{})
	}
	l, err := ParseLists(allowCIDRs, allowSpecial)
	if err != nil {
		return nil, err
	}
	g.pol.Store(&policy{allow: l.Allow, special: l.Special, denied: g.denied, generation: 1})
	return g, nil
}

// Lists are the operator-configured ranges of a policy, masked, in configuration order.
type Lists struct {
	Allow   []netip.Prefix
	Special []netip.Prefix
}

// ParseLists parses allow and allow-special CIDR strings exactly as the constructors and Replace do.
func ParseLists(allowCIDRs, allowSpecial []string) (Lists, error) {
	var l Lists
	for _, c := range allowCIDRs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return Lists{}, fmt.Errorf("egress allow cidr %q: %w", c, err)
		}
		l.Allow = append(l.Allow, p.Masked())
	}
	for _, c := range allowSpecial {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return Lists{}, fmt.Errorf("egress special cidr %q: %w", c, err)
		}
		l.Special = append(l.Special, p.Masked())
	}
	return l, nil
}

// Snapshot is a copy of a guard's current lists and the generation of the policy they belong to.
type Snapshot struct {
	Lists
	Generation uint64
	Tracked    bool
}

// Snapshot returns the current policy's lists (copies; the caller may modify them).
func (g *Guard) Snapshot() Snapshot {
	p := g.pol.Load()
	return Snapshot{Lists: Lists{Allow: slices.Clone(p.allow), Special: slices.Clone(p.special)}, Generation: p.generation, Tracked: g.tracked}
}

// Replace validates the new lists (same parsing as the constructors) and, only if they are valid, swaps them in as
// the guard's policy; on an error the old policy stays. After the swap it sweeps the tracked connections (Sweep), so
// when Replace returns no connection this guard tracks is open to a peer the new policy denies, and every Dial whose
// re-check runs from now on uses the new policy. The denied ranges, resolver and dial timeout do not change.
func (g *Guard) Replace(allowCIDRs, allowSpecial []string) error {
	l, err := ParseLists(allowCIDRs, allowSpecial)
	if err != nil {
		return err
	}
	g.replaceMu.Lock()
	defer g.replaceMu.Unlock()
	old := g.pol.Load()
	g.pol.Store(&policy{allow: l.Allow, special: l.Special, denied: g.denied, generation: old.generation + 1})
	g.Sweep()
	return nil
}

// Sweep closes every tracked connection whose peer the current policy denies and returns how many it closed. It does
// nothing on an untracked guard.
func (g *Guard) Sweep() int {
	if !g.tracked {
		return 0
	}
	var victims []*trackedConn
	g.mu.Lock()
	p := g.pol.Load()
	for c := range g.conns {
		if p.check(c.peer) != nil {
			victims = append(victims, c)
		}
	}
	g.mu.Unlock()
	// Close outside the lock: Close unregisters, which takes g.mu.
	for _, c := range victims {
		_ = c.Close()
	}
	return len(victims)
}

// trackedLen reports the size of the tracked set (tests).
func (g *Guard) trackedLen() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.conns)
}

// trackedConn is a connection in a tracked guard's set; Close removes it from the set. It wraps the dialed connection
// and is therefore not a *net.TCPConn: callers that need TCP-specific methods (CloseWrite, SetLinger, ...) cannot type
// assert on connections from a tracked guard.
type trackedConn struct {
	net.Conn
	g      *Guard
	peer   netip.Addr
	once   sync.Once
	closed atomic.Bool
	err    error
}

// Close closes the connection and removes it from the set. Like net.Conn implementations in the standard library, a
// second Close (including one after a sweep closed the connection) returns net.ErrClosed.
func (c *trackedConn) Close() error {
	first := false
	c.once.Do(func() {
		first = true
		c.closed.Store(true)
		c.g.mu.Lock()
		delete(c.g.conns, c)
		c.g.mu.Unlock()
		c.err = c.Conn.Close()
	})
	if !first {
		return net.ErrClosed
	}
	return c.err
}

func (g *Guard) register(c net.Conn, peer netip.Addr) *trackedConn {
	tc := &trackedConn{Conn: c, g: g, peer: peer}
	g.mu.Lock()
	g.conns[tc] = struct{}{}
	g.mu.Unlock()
	return tc
}

// PolicyDiff is what changed between two sets of lists.
type PolicyDiff struct {
	Allow   ListDiff
	Special ListDiff
}

// ListDiff holds the prefixes added to and removed from one list.
type ListDiff struct {
	Added   []netip.Prefix
	Removed []netip.Prefix
}

// Empty reports whether nothing changed.
func (d PolicyDiff) Empty() bool {
	return len(d.Allow.Added) == 0 && len(d.Allow.Removed) == 0 && len(d.Special.Added) == 0 && len(d.Special.Removed) == 0
}

// Diff compares two sets of lists as sets of masked prefixes: order and duplicates do not count. Added prefixes
// are in new's order, removed ones in old's order. It is pure.
func Diff(old, new Lists) PolicyDiff {
	return PolicyDiff{Allow: diffList(old.Allow, new.Allow), Special: diffList(old.Special, new.Special)}
}

func diffList(old, new []netip.Prefix) ListDiff {
	in := func(ps []netip.Prefix) map[netip.Prefix]bool {
		m := make(map[netip.Prefix]bool, len(ps))
		for _, p := range ps {
			m[p.Masked()] = true
		}
		return m
	}
	o, n := in(old), in(new)
	var d ListDiff
	seen := map[netip.Prefix]bool{}
	for _, p := range new {
		if p = p.Masked(); !o[p] && !seen[p] {
			d.Added = append(d.Added, p)
			seen[p] = true
		}
	}
	for _, p := range old {
		if p = p.Masked(); !n[p] && !seen[p] {
			d.Removed = append(d.Removed, p)
			seen[p] = true
		}
	}
	return d
}

// AllowedAddr reports whether ip may be dialed under the current policy.
func (g *Guard) AllowedAddr(ip netip.Addr) error {
	return g.pol.Load().check(ip)
}

func (p *policy) check(ip netip.Addr) error {
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() {
		return fmt.Errorf("%w: invalid address", ErrDenied)
	}
	inAllow := false
	for _, a := range p.allow {
		if a.Contains(ip) {
			inAllow = true
			break
		}
	}
	if !inAllow {
		return fmt.Errorf("%w: %s is outside egress.allow_cidrs", ErrDenied, ip)
	}
	for _, d := range p.denied {
		if d.Contains(ip) && !containedIn(p.special, ip) {
			return fmt.Errorf("%w: %s is in denied range %s (re-allow it with allow_special_cidrs)", ErrDenied, ip, d)
		}
	}
	return nil
}

func containedIn(ps []netip.Prefix, ip netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

var hostnameRE = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\.?$`)

// ValidateDestination checks a stored destination address at save time: an IP must satisfy the policy; a host name
// must be syntactically valid (it is re-checked after resolution at dial time).
func (g *Guard) ValidateDestination(host string, port int) error {
	return g.pol.Load().validate(host, port)
}

func (p *policy) validate(host string, port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("%w: invalid port %d", ErrDenied, port)
	}
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return p.check(ip)
	}
	if len(host) > 253 || !hostnameRE.MatchString(host) {
		return fmt.Errorf("%w: %q is neither an IP address nor a valid host name", ErrDenied, host)
	}
	if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return fmt.Errorf("%w: localhost is not a valid destination name", ErrDenied)
	}
	return nil
}

// Resolve returns the address to dial. Every resolved address must be permitted; mixed answers are refused.
func (g *Guard) Resolve(ctx context.Context, host string, port int) (netip.AddrPort, error) {
	return g.resolve(ctx, g.pol.Load(), host, port)
}

func (g *Guard) resolve(ctx context.Context, p *policy, host string, port int) (netip.AddrPort, error) {
	if err := p.validate(host, port); err != nil {
		return netip.AddrPort{}, err
	}
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return netip.AddrPortFrom(ip.Unmap(), uint16(port)), nil //nolint:gosec // validated range
	}
	addrs, err := g.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("resolve %s: %w", host, err)
	}
	if len(addrs) == 0 {
		return netip.AddrPort{}, fmt.Errorf("resolve %s: no addresses", host)
	}
	for _, a := range addrs {
		if err := p.check(a); err != nil {
			return netip.AddrPort{}, fmt.Errorf("%s resolved to a forbidden address: %w", host, err)
		}
	}
	return netip.AddrPortFrom(addrs[0].Unmap(), uint16(port)), nil //nolint:gosec // validated range
}

// Dial resolves host through the policy and connects to the validated address. Resolution, the address checks and
// the dialer's Control hook (which re-validates the socket's peer address before connect) all use the policy loaded
// at the start of the call. After the connection is established, Dial registers it in the tracked set (tracked guards
// only) and then checks the peer against the current policy, closing the connection on a deny. Against Replace's
// "swap, then sweep", register-then-check means no connection escapes both: it was either registered before the
// sweep read the set (the sweep closes it) or registered after it, when the swap had already happened (the re-check
// denies it).
func (g *Guard) Dial(ctx context.Context, host string, port int) (net.Conn, error) {
	p := g.pol.Load()
	g.at(ctx, stageStart, p.generation)
	ap, err := g.resolve(ctx, p, host, port)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{
		Timeout: g.timeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			g.at(ctx, stageControl, p.generation)
			h, ps, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip, err := netip.ParseAddr(h)
			if err != nil {
				return fmt.Errorf("%w: unparsable peer %q", ErrDenied, address)
			}
			if pn, _ := strconv.Atoi(ps); pn != port {
				return fmt.Errorf("%w: unexpected port %s", ErrDenied, ps)
			}
			return p.check(ip)
		},
	}
	c, err := d.DialContext(ctx, "tcp", ap.String())
	if err != nil {
		return nil, err
	}
	g.at(ctx, stageDialed, p.generation)
	peer, ok := peerAddr(c)
	if !ok {
		_ = c.Close()
		return nil, fmt.Errorf("%w: unknown peer address %v", ErrDenied, c.RemoteAddr())
	}
	if g.tracked {
		c = g.register(c, peer)
	}
	g.at(ctx, stageRegistered, p.generation)
	cur := g.pol.Load()
	if err := cur.check(peer); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("egress policy changed during connect: %w", err)
	}
	g.at(ctx, stageChecked, cur.generation)
	return c, nil
}

func peerAddr(c net.Conn) (netip.Addr, bool) {
	ta, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return netip.Addr{}, false
	}
	ip, ok := netip.AddrFromSlice(ta.IP)
	return ip.Unmap(), ok
}
