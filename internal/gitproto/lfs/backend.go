package lfs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"
)

// Operation is the transfer direction a session was opened for (the second argument of git-lfs-transfer).
type Operation string

// The two operations of the protocol.
const (
	Download Operation = "download"
	Upload   Operation = "upload"
)

// Action is what the client may do with an object after a batch.
type Action string

// The batch actions of the protocol.
const (
	ActionNoop     Action = "noop"
	ActionDownload Action = "download"
	ActionUpload   Action = "upload"
)

// Object is an OID with its declared size.
type Object struct {
	OID  string
	Size int64
}

// BatchRequest is a checked batch command: the arguments are validated and the objects are unique.
type BatchRequest struct {
	Operation Operation
	// Ref is the refname argument, informational only (may be empty or a bare prefix).
	Ref     string
	Objects []Object
}

// BatchResult is the backend's answer for one object. A non-nil Err is the object's refusal (for example a 404 for
// a missing download). The agent is offered the session's action for it (never noop, which git-lfs reads as success)
// and gets the refusal as the answer of get-object or put-object, without a call to Get or Put.
type BatchResult struct {
	OID    string
	Action Action
	Err    error
}

// Backend is the upstream side. Implementations must not trust OIDs, sizes or data beyond what this package has
// checked, and must not put host-chosen text into errors other than through StatusError.
type Backend interface {
	// Batch answers every requested object exactly once. A download session may answer download or noop, an upload
	// session upload or noop.
	Batch(ctx context.Context, req BatchRequest) ([]BatchResult, error)
	// Get opens an object of a download session. The server checks size and digest of what is read.
	Get(ctx context.Context, oid string, size int64) (io.ReadCloser, error)
	// Put stores an object. body yields exactly size bytes whose SHA-256 is oid: it fails with an error that wraps
	// ErrMismatch otherwise, before the last byte is returned. A backend must consume body to EOF and treat any
	// read error as a failed upload.
	Put(ctx context.Context, oid string, size int64, body io.Reader) error
	// Verify confirms a stored object of an upload session; it is only called after a verified Put.
	Verify(ctx context.Context, oid string, size int64) error
}

// ErrMismatch is the error of a body that does not have its declared size or SHA-256.
var ErrMismatch = errors.New("lfs: object does not match its declared size or oid")

// StatusError is an error the agent may see: an HTTP-style status code (400-599) and a short message.
type StatusError struct {
	Code    int
	Message string
}

// NewStatusError returns a StatusError.
func NewStatusError(code int, format string, args ...any) *StatusError {
	return &StatusError{Code: code, Message: fmt.Sprintf(format, args...)}
}

func (e *StatusError) Error() string { return fmt.Sprintf("lfs: status %d: %s", e.Code, e.Message) }

// Events, for the recorder of the caller. Neither carries URLs, headers or data.

// Result classes of ObjectEvent.
const (
	ResultOK        = "ok"
	ResultRefused   = "refused"
	ResultMismatch  = "mismatch"
	ResultHostError = "host_error"
	ResultLimit     = "limit"
	// ResultTimeout is a transfer the host side ended for lack of progress (a 504 from the backend).
	ResultTimeout = "timeout"
	// ResultAborted is a transfer that ended because the agent's side of the stream failed or the session was ended
	// (the agent disconnected, the gateway terminated the channel); the host is not at fault.
	ResultAborted = "aborted"
)

// BatchEvent describes one batch command.
type BatchEvent struct {
	Objects   int
	TotalSize int64
	Status    int
	Download  int
	Upload    int
	Noop      int
}

// ObjectEvent describes one get-object, put-object or verify-object command.
type ObjectEvent struct {
	Command string
	OID     string
	Size    int64
	// Bytes is the number of data bytes moved.
	Bytes int64
	// Status is the status sent to the agent (0 when the session ended before a status could be sent).
	Status int
	Result string
	// Duration is the time from the command's arrival to its end.
	Duration time.Duration
}
