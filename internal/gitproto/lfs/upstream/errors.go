package upstream

import (
	"errors"
	"net/url"

	"github.com/aurimasniekis/go-hallpass/internal/gitproto/lfs"
)

// upstreamError is what the agent may see (an lfs.StatusError with fixed text) plus a cause for the caller's logs.
// The cause never carries a URL: *url.Error values are unwrapped before they are kept (see scrub).
type upstreamError struct {
	status *lfs.StatusError
	cause  error
	// host is the validated host name a policy refusal (lfs.hosts) names, for the caller's records.
	host string
}

// RefusedHost returns the host name of a URL that err refused because it is not in the git remote's lfs.hosts
// ("" for any other error). The name is validated; it lets the recorder show the operator which host to review.
func RefusedHost(err error) string {
	var ue *upstreamError
	if errors.As(err, &ue) {
		return ue.host
	}
	return ""
}

func (e *upstreamError) Error() string {
	if e.cause == nil {
		return e.status.Error()
	}
	return e.status.Error() + ": " + e.cause.Error()
}

func (e *upstreamError) Unwrap() []error {
	if e.cause == nil {
		return []error{e.status}
	}
	return []error{e.status, e.cause}
}

// fail returns an upstreamError. format and args must not contain host-chosen text other than validated host names.
func fail(code int, cause error, format string, args ...any) error {
	return &upstreamError{status: lfs.NewStatusError(code, format, args...), cause: scrub(cause)}
}

// scrub removes *url.Error wrappers (their text contains the request URL, which may be signed).
func scrub(err error) error {
	var ue *url.Error
	for errors.As(err, &ue) {
		if ue.Err == nil {
			return errors.New(ue.Op + " failed")
		}
		err = ue.Err
	}
	return err
}

// statusCode returns the agent-facing code of err (0 when err carries none).
func statusCode(err error) int {
	var se *lfs.StatusError
	if errors.As(err, &se) {
		return se.Code
	}
	return 0
}
