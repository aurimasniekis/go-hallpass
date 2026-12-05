package sshproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
	"testing"

	"github.com/aurimasniekis/go-hallpass/internal/access"
	"github.com/aurimasniekis/go-hallpass/internal/egress"
)

type fakeRefusal struct {
	egress bool
	end    *access.RoleEnd
}

func (f fakeRefusal) EgressRefused() bool { return f.egress }
func (f fakeRefusal) EndDetail() (access.RoleEnd, bool) {
	if f.end == nil {
		return access.RoleEnd{}, false
	}
	return *f.end, true
}

func TestOpenRefusalAttribution(t *testing.T) {
	re := &access.RoleEnd{Detail: "x", RoleID: "r1", RoleVersion: 3}
	for _, tc := range []struct {
		name     string
		src      fakeRefusal
		want     string // substring of Detail; empty: Detail untouched
		wantData bool
	}{
		{"none", fakeRefusal{}, "", false},
		{"egress", fakeRefusal{egress: true}, access.ReasonEgressChanged, false},
		{"role", fakeRefusal{end: re}, access.ReasonRoleChanged, true},
		{"egress wins over role", fakeRefusal{egress: true, end: re}, access.ReasonEgressChanged, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := openRefusal(Result{GatewayCode: CodeAccessEnded, Reason: "failed_before_start"}, tc.src)
			if tc.want == "" && res.Detail != "" || !strings.Contains(res.Detail, tc.want) {
				t.Errorf("detail %q, want it to contain %q", res.Detail, tc.want)
			}
			if (res.Data != nil) != tc.wantData || res.GatewayCode != CodeAccessEnded || res.Reason != "failed_before_start" {
				t.Errorf("result %+v", res)
			}
		})
	}
}

type fakeConn struct{ a net.Addr }

func (f fakeConn) RemoteAddr() net.Addr { return f.a }

func TestUpstreamAddrFailsClosedOnNonTCP(t *testing.T) {
	for _, a := range []net.Addr{&net.UnixAddr{Name: "/x", Net: "unix"}, &net.TCPAddr{}, nil} {
		if ip, ok := upstreamAddr(fakeConn{a}); ok || ip.IsValid() {
			t.Errorf("%v: got %v, %v; want refused", a, ip, ok)
		}
	}
	ip, ok := upstreamAddr(fakeConn{&net.TCPAddr{IP: net.ParseIP("::ffff:10.1.2.3"), Port: 22}})
	if !ok || ip.String() != "10.1.2.3" {
		t.Errorf("tcp: %v %v", ip, ok)
	}
}

func TestFailureDetailIsClassifiedAndAddressFree(t *testing.T) {
	addr := "10.20.30.40:22"
	for _, tc := range []struct {
		stage string
		err   error
		want  string
	}{
		{"destination connection", fmt.Errorf("dial tcp %s: %w", addr, syscall.ECONNREFUSED), "refused the connection"},
		{"destination connection", fmt.Errorf("dial tcp %s: %w", addr, context.DeadlineExceeded), "timeout"},
		{"destination connection", fmt.Errorf("dial %s: %w", addr, egress.ErrDenied), "egress policy"},
		{"destination connection", &net.DNSError{Err: "no such host", Name: "web1.internal"}, "did not resolve"},
		{"destination connection", fmt.Errorf("ssh: handshake failed: ssh: unable to authenticate, attempted methods [none publickey], no supported methods remain"), "login credential"},
		{"destination connection", errors.New("something else at " + addr), "connection failed"},
		{"login credential", errors.New("no active credential"), "no active login credential"},
		{"recording unavailable", errors.New("disk"), "recording"},
	} {
		got := failureDetail(tc.stage, tc.err)
		if !strings.Contains(got, tc.want) || strings.Contains(got, "10.20.30.40") || strings.Contains(got, "web1.internal") {
			t.Errorf("%s / %v: %q", tc.stage, tc.err, got)
		}
	}
	if d := terminationDetail("destination_keepalive_timeout"); !strings.Contains(d, "stopped responding") {
		t.Errorf("termination detail %q", d)
	}
}
