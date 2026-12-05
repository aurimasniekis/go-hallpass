package sshproxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"

	"golang.org/x/crypto/ssh"

	"github.com/aurimasniekis/go-hallpass/internal/access"
	"github.com/aurimasniekis/go-hallpass/internal/destssh"
	"github.com/aurimasniekis/go-hallpass/internal/egress"
)

// failureDetail classifies why a channel failed before it started into a short, stable, address-free sentence for
// operators (stored as ssh_channels.close_detail). Raw errors stay in the gateway log: they can contain addresses
// that operators without inventory.address.read must not see (HP-SRV-010).
func failureDetail(stage string, err error) string {
	switch stage {
	case "recording unavailable", "recording exec":
		return "recording could not be started (mandatory recording)"
	case "server lookup":
		return "server not found"
	case "host identity":
		return "no usable host identity for the server (enroll or confirm its host key)"
	case "login credential":
		return "no active login credential for the role"
	case "destination connection":
		return dialDetail(err)
	case "destination session":
		return "destination refused to open a session"
	case "destination pty":
		return "destination refused the terminal (PTY) request"
	case "start":
		return "destination refused to start the shell or command"
	case "activate", "access ended":
		return "access ended before the channel started"
	}
	return "channel setup failed (" + stage + ")"
}

// dialDetail classifies destination connection errors.
func dialDetail(err error) string {
	var ne net.Error
	var dnsErr *net.DNSError
	switch {
	case err == nil:
		return "destination connection failed"
	case errors.Is(err, egress.ErrDenied):
		return "destination address not permitted by the egress policy"
	}
	if _, ok := destssh.IsHostKeyError(err); ok {
		return "destination host key changed or unknown (host verification failed)"
	}
	switch {
	case errors.As(err, &dnsErr):
		return "destination name did not resolve"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "destination refused the connection (nothing listening on the SSH port?)"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "destination unreachable (no route)"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "destination unreachable (timeout)"
	case isAuthError(err):
		return "destination refused the login credential (check authorized_keys or certificate trust)"
	case errors.Is(err, syscall.ECONNRESET), strings.Contains(err.Error(), "handshake failed"):
		return "SSH handshake with the destination failed"
	}
	return "destination connection failed"
}

// upstreamAddr is the peer address of a destination connection (access.Live.Upstream). ok is false when the peer is not
// a TCP address: the zero Addr is never checked by the enforcer, so callers fail closed and refuse such a channel
// rather than register it unchecked. Destination connections come from egress.Guard.Dial, so this is always ok in
// practice.
func upstreamAddr(c interface{ RemoteAddr() net.Addr }) (addr netip.Addr, ok bool) {
	ta, isTCP := c.RemoteAddr().(*net.TCPAddr)
	if !isTCP {
		return netip.Addr{}, false
	}
	ip, ok := netip.AddrFromSlice(ta.IP)
	if !ok {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

func isAuthError(err error) bool {
	var se *ssh.ServerAuthError
	return errors.As(err, &se) || strings.Contains(err.Error(), "unable to authenticate")
}

// roleEnd adds the classified detail and the role version of a role_changed end to res (ADR-0067 item 11). The agent is
// told only the reason; the detail is for the timeline.
func roleEnd(res *Result, live *access.Live) {
	if res.Reason != access.ReasonRoleChanged {
		return
	}
	if re, ok := live.EndDetail(); ok {
		res.Detail = re.Detail
		res.Data = map[string]any{"role_id": re.RoleID, "role_version": re.RoleVersion}
	}
}

// refusalSource is the part of *access.Live that openRefusal reads (an interface so that a unit test can drive each
// attribution without an enforcer).
type refusalSource interface {
	EgressRefused() bool
	EndDetail() (access.RoleEnd, bool)
}

// openRefusal attributes a channel that Enforcer.Register refused because its role was edited while it was opening
// (ADR-0067 item 8): the refusal keeps its failed_before_start reason and exit code, and its close data names the role,
// the version the re-check read and the role_changed detail. The agent is not told more than before.
//
// A channel refused because the egress policy no longer allows its destination (a narrowing reload while it was
// opening, ADR-0069 §3) is attributed the same way, with the egress_changed reason in its detail and no address.
func openRefusal(res Result, live refusalSource) Result {
	if live.EgressRefused() {
		res.Detail = "egress policy changed while the channel was opening (" + access.ReasonEgressChanged + ")"
		return res
	}
	if re, ok := live.EndDetail(); ok {
		res.Detail = "role changed while the channel was opening (" + access.ReasonRoleChanged + ")"
		res.Data = map[string]any{"role_changed_detail": re.Detail, "role_id": re.RoleID, "role_version": re.RoleVersion}
	}
	return res
}

// terminationDetail describes why the gateway ended an active channel.
func terminationDetail(reason string) string {
	switch reason {
	case "recording_failed":
		return "recording failed; mandatory recording ends the channel"
	case "idle_timeout":
		return "idle timeout"
	case "agent_disconnected":
		return "agent disconnected"
	case "destination_keepalive_timeout":
		return "destination stopped responding (keepalive timeout)"
	case "destination_keepalive_failed":
		return "destination connection lost"
	case access.ReasonExpired:
		return "grant expired"
	case access.ReasonOperator:
		return "grant revoked by an operator"
	case access.ReasonAgentDisabled:
		return "agent disabled"
	case access.ReasonEgressChanged:
		return "egress policy changed: the destination is no longer allowed"
	}
	return strings.ReplaceAll(reason, "_", " ")
}
