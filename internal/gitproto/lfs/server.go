package lfs

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// Defaults of Config.
const (
	DefaultMaxObjectBytes  int64 = 2 << 30
	DefaultMaxBatchObjects       = 100
	DefaultMaxSessionOIDs        = 10000
	DefaultMaxBatches            = 64

	// drainSlack is added to the object limit when discarding the data of a refused request.
	drainSlack = 1 << 20
)

// ErrClosedWithoutQuit is returned by Serve when the client closed the stream between two commands without
// sending quit.
var ErrClosedWithoutQuit = errors.New("lfs: client closed the connection without quit")

// Config configures one session.
type Config struct {
	// Operation is what the session was opened for; it decides which commands are allowed.
	Operation Operation
	Backend   Backend
	// MaxObjectBytes is the largest object a batch may declare (default DefaultMaxObjectBytes).
	MaxObjectBytes int64
	// MaxBatchObjects bounds the objects of one batch (default DefaultMaxBatchObjects).
	MaxBatchObjects int
	// MaxSessionOIDs bounds the distinct OIDs one session may announce (default DefaultMaxSessionOIDs).
	MaxSessionOIDs int
	// MaxBatches bounds the batch commands of one session (default DefaultMaxBatches); each one is an authenticated
	// call to the git host, so re-batching known objects must not be free. Further batches are answered with 429.
	MaxBatches int
	// OnBatch and OnObject, when set, are called after each batch and object command (for recording).
	OnBatch  func(BatchEvent)
	OnObject func(ObjectEvent)
}

type objState struct {
	size     int64
	action   Action
	uploaded bool
	// refusal is the backend's per-object refusal from the batch; get-object and put-object answer it without
	// calling the backend.
	refusal error
}

type session struct {
	cfg  Config
	r    *pktReader
	w    pktWriter
	objs map[string]*objState
	// batches counts the batch commands received.
	batches int
}

// Serve runs the protocol on r and w until the client sends quit (nil), the stream ends, the context is done or a
// framing violation occurs (an error wrapping ErrProtocol). The caller closes the connection.
func Serve(ctx context.Context, r io.Reader, w io.Writer, cfg Config) error {
	if cfg.Backend == nil {
		return errors.New("lfs: no backend")
	}
	if cfg.Operation != Download && cfg.Operation != Upload {
		return fmt.Errorf("lfs: invalid operation %q", cfg.Operation)
	}
	if cfg.MaxObjectBytes < 0 || cfg.MaxBatchObjects < 0 || cfg.MaxSessionOIDs < 0 || cfg.MaxBatches < 0 {
		return errors.New("lfs: negative limit")
	}
	if cfg.MaxObjectBytes == 0 {
		cfg.MaxObjectBytes = DefaultMaxObjectBytes
	}
	if cfg.MaxBatchObjects == 0 {
		cfg.MaxBatchObjects = DefaultMaxBatchObjects
	}
	if cfg.MaxSessionOIDs == 0 {
		cfg.MaxSessionOIDs = DefaultMaxSessionOIDs
	}
	if cfg.MaxBatches == 0 {
		cfg.MaxBatches = DefaultMaxBatches
	}
	s := &session{cfg: cfg, r: newPktReader(r), w: pktWriter{bufio.NewWriterSize(w, 64<<10)}, objs: map[string]*objState{}}
	if err := s.negotiate(); err != nil {
		return err
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		req, err := readRequest(s.r)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return ErrClosedWithoutQuit
			}
			return err
		}
		done, err := s.dispatch(ctx, req)
		if err != nil {
			return err
		}
		if done {
			return nil
		}
	}
}

// negotiate advertises version 1 (never locking) and reads the client's version request.
func (s *session) negotiate() error {
	if err := s.w.line("version=1"); err != nil {
		return err
	}
	if err := s.w.flush(); err != nil {
		return err
	}
	if err := s.w.w.Flush(); err != nil {
		return err
	}
	var first string
	for i := 0; ; i++ {
		kind, b, err := s.r.next(maxTextLine)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return protoErr("stream ended during negotiation")
			}
			return err
		}
		if kind == pktFlush {
			break
		}
		if kind != pktData || i >= maxArgLines {
			return protoErr("malformed version request")
		}
		line, err := text(b)
		if err != nil {
			return err
		}
		if i == 0 {
			first = line
		}
	}
	if first != "version 1" {
		if err := s.errorStatus(400, "unsupported version: only version 1 is supported"); err != nil {
			return err
		}
		return protoErr("unsupported protocol version")
	}
	return s.ok()
}

func (s *session) dispatch(ctx context.Context, req *request) (done bool, err error) {
	switch req.name {
	case "quit":
		if err := s.drainRefused(req); err != nil {
			return false, err
		}
		return true, s.ok()
	case "batch":
		return false, s.batch(ctx, req)
	case "get-object":
		return false, s.get(ctx, req)
	case "put-object":
		return false, s.put(ctx, req)
	case "verify-object":
		return false, s.verify(ctx, req)
	default:
		// Includes lock, unlock and list-lock: the locking capability is not advertised.
		if err := s.drainRefused(req); err != nil {
			return false, err
		}
		return false, s.errorStatus(400, "unknown command")
	}
}

// drainRefused discards the data part of a request we do not process.
func (s *session) drainRefused(req *request) error {
	if req.end == pktDelim {
		return s.r.drain(s.cfg.MaxObjectBytes + drainSlack)
	}
	return nil
}

// --- responses ---

func (s *session) ok(args ...string) error {
	if err := s.w.line("status 200"); err != nil {
		return err
	}
	for _, a := range args {
		if err := s.w.line(a); err != nil {
			return err
		}
	}
	if err := s.w.flush(); err != nil {
		return err
	}
	return s.w.w.Flush()
}

func (s *session) errorStatus(code int, msg string) error {
	if err := s.w.line("status " + strconv.Itoa(code)); err != nil {
		return err
	}
	if err := s.w.delim(); err != nil {
		return err
	}
	for i, l := range strings.Split(sanitizeMessage(msg), "\n") {
		if i >= 8 {
			break
		}
		if err := s.w.line(l); err != nil {
			return err
		}
	}
	if err := s.w.flush(); err != nil {
		return err
	}
	return s.w.w.Flush()
}

func sanitizeMessage(m string) string {
	var sb strings.Builder
	for _, r := range m {
		switch {
		case r == '\n':
			sb.WriteRune(r)
		case r < 0x20 || r == 0x7f || r == 0xfffd:
			sb.WriteByte('?')
		default:
			sb.WriteRune(r)
		}
		if sb.Len() > 1000 {
			break
		}
	}
	if sb.Len() == 0 {
		return "error"
	}
	return sb.String()
}

// statusOf maps a backend error to what the agent sees and to an event result class. Only a StatusError's text is
// relayed; anything else is an opaque 500.
func statusOf(err error) (code int, msg, result string) {
	var se *StatusError
	switch {
	case errors.Is(err, ErrMismatch):
		return 422, "object does not match its declared size or oid", ResultMismatch
	case errors.As(err, &se) && se.Code >= 400 && se.Code <= 599:
		switch {
		case se.Code == 413:
			result = ResultLimit
		case se.Code == 504:
			result = ResultTimeout
		case se.Code >= 500:
			result = ResultHostError
		default:
			result = ResultRefused
		}
		return se.Code, se.Message, result
	default:
		return 500, "internal error", ResultHostError
	}
}

func (s *session) respondErr(err error) (int, string, error) {
	code, msg, result := statusOf(err)
	return code, result, s.errorStatus(code, msg)
}

func (s *session) object(cmd, oid string, size, bytes int64, status int, result string, start time.Time) {
	if s.cfg.OnObject != nil {
		s.cfg.OnObject(ObjectEvent{Command: cmd, OID: oid, Size: size, Bytes: bytes, Status: status, Result: result,
			Duration: time.Since(start)})
	}
}

// agentWriteError is a failed write to the agent: the agent's side of the stream is gone, not the host's.
type agentWriteError struct{ err error }

func (e *agentWriteError) Error() string { return "lfs: writing to the client: " + e.err.Error() }
func (e *agentWriteError) Unwrap() error { return e.err }

// streamResult classifies an error that ended a get-object stream after its 200 header went out.
func streamResult(ctx context.Context, err error) string {
	var we *agentWriteError
	switch {
	case errors.Is(err, ErrMismatch):
		return ResultMismatch
	case errors.As(err, &we), ctx.Err() != nil:
		return ResultAborted
	}
	_, _, result := statusOf(err)
	return result
}

// --- batch ---

func (s *session) batch(ctx context.Context, req *request) error {
	if req.arg != "" {
		if err := s.drainRefused(req); err != nil {
			return err
		}
		return s.errorStatus(400, "batch takes no argument")
	}
	var lines []string
	tooMany := false
	if req.end == pktDelim {
		// Read the object lines with a bound; more than the limit is answered with 413 after resync.
		budget := 10 * s.cfg.MaxBatchObjects
		for {
			kind, b, err := s.r.next(maxOIDLineLen)
			if err != nil {
				if errors.Is(err, io.EOF) {
					return protoErr("stream ended inside a batch request")
				}
				return err
			}
			if kind == pktFlush {
				break
			}
			if kind != pktData {
				return protoErr("unexpected delim-pkt in the object list")
			}
			if budget--; budget < 0 {
				return protoErr("batch object list exceeds the limit")
			}
			if len(lines) >= s.cfg.MaxBatchObjects {
				tooMany = true
				continue
			}
			l, err := text(b)
			if err != nil {
				return err
			}
			lines = append(lines, l)
		}
	}
	if s.batches++; s.batches > s.cfg.MaxBatches {
		s.batchEvent(nil, nil, 429)
		return s.errorStatus(429, fmt.Sprintf("too many batch commands in this channel (limit %d)", s.cfg.MaxBatches))
	}
	if tooMany {
		return s.errorStatus(413, fmt.Sprintf("too many objects in a batch (limit %d)", s.cfg.MaxBatchObjects))
	}
	ref, objs, err := parseBatch(req.args, lines, batchLimits{s.cfg.MaxBatchObjects, s.cfg.MaxObjectBytes})
	if err != nil {
		code, _, _ := statusOf(err)
		s.batchEvent(nil, nil, code)
		_, _, werr := s.respondErr(err)
		return werr
	}
	newOIDs := 0
	for _, o := range objs {
		if _, known := s.objs[o.OID]; !known {
			newOIDs++
		}
	}
	if len(s.objs)+newOIDs > s.cfg.MaxSessionOIDs {
		s.batchEvent(objs, nil, 413)
		return s.errorStatus(413, "too many distinct objects in this session")
	}
	res, err := s.cfg.Backend.Batch(ctx, BatchRequest{Operation: s.cfg.Operation, Ref: ref, Objects: objs})
	if err == nil {
		res, err = s.checkResults(objs, res)
	}
	if err != nil {
		code, _, werr := s.respondErr(err)
		s.batchEvent(objs, nil, code)
		return werr
	}
	if err := s.w.line("status 200"); err != nil {
		return err
	}
	if err := s.w.delim(); err != nil {
		return err
	}
	for i, o := range objs {
		act := batchAction(s.cfg.Operation, res[i])
		if prev := s.objs[o.OID]; prev == nil || prev.size != o.Size || prev.action != act || prev.refusal != nil || res[i].Err != nil {
			s.objs[o.OID] = &objState{size: o.Size, action: act, refusal: res[i].Err}
		}
		if err := s.w.line(o.OID + " " + strconv.FormatInt(o.Size, 10) + " " + string(act)); err != nil {
			return err
		}
	}
	if err := s.w.flush(); err != nil {
		return err
	}
	s.batchEvent(objs, res, 200)
	return s.w.w.Flush()
}

// batchAction is the action announced to the agent. A refused object is announced with the session's action, never
// as noop: git-lfs treats noop as "nothing to do" and would report success without the object. The refusal is
// answered on the object command instead.
func batchAction(op Operation, r BatchResult) Action {
	if r.Err == nil {
		return r.Action
	}
	if op == Download {
		return ActionDownload
	}
	return ActionUpload
}

// checkResults aligns the backend's answers with the request order and checks them against the operation.
func (s *session) checkResults(objs []Object, res []BatchResult) ([]BatchResult, error) {
	if len(res) != len(objs) {
		return nil, errors.New("lfs: backend answered the wrong number of objects")
	}
	byOID := make(map[string]BatchResult, len(res))
	for _, r := range res {
		if _, dup := byOID[r.OID]; dup {
			return nil, errors.New("lfs: backend answered an object twice")
		}
		byOID[r.OID] = r
	}
	out := make([]BatchResult, len(objs))
	for i, o := range objs {
		r, ok := byOID[o.OID]
		if !ok {
			return nil, errors.New("lfs: backend did not answer an object")
		}
		switch r.Action {
		case ActionNoop:
		case ActionDownload:
			if s.cfg.Operation != Download {
				return nil, errors.New("lfs: backend answered a download action in an upload session")
			}
		case ActionUpload:
			if s.cfg.Operation != Upload {
				return nil, errors.New("lfs: backend answered an upload action in a download session")
			}
		default:
			return nil, errors.New("lfs: backend answered an unknown action")
		}
		out[i] = r
	}
	return out, nil
}

func (s *session) batchEvent(objs []Object, res []BatchResult, status int) {
	if s.cfg.OnBatch == nil {
		return
	}
	ev := BatchEvent{Objects: len(objs), Status: status}
	for _, o := range objs {
		ev.TotalSize += o.Size
	}
	for _, r := range res {
		switch batchAction(s.cfg.Operation, r) {
		case ActionDownload:
			ev.Download++
		case ActionUpload:
			ev.Upload++
		default:
			ev.Noop++
		}
	}
	s.cfg.OnBatch(ev)
}

// --- object commands ---

// objectRequest checks what get-object, put-object and verify-object have in common: the OID, the arguments and
// that the OID was announced by a batch of this session with the wanted action and the declared size. A
// non-nil refusal is answered by the caller (after the data part, if any, was discarded).
func (s *session) objectRequest(req *request, want Action) (oid string, size int64, st *objState, refusal error) {
	oid = req.arg
	if !validOID(oid) {
		return "", 0, nil, NewStatusError(400, "invalid oid")
	}
	args, err := parseArgs(req.args)
	if err != nil {
		return oid, 0, nil, err
	}
	// id and token are opaque server values; this server never issues them and ignores them. git-lfs also sends
	// size= with get-object; it is optional there, required elsewhere, and always has to match the batch.
	sizeArg, haveSize := args["size"]
	if haveSize || want != ActionDownload {
		sz, ok := parseSize(sizeArg)
		if !ok {
			return oid, 0, nil, NewStatusError(400, "a valid size argument is required")
		}
		size = sz
	}
	if (s.cfg.Operation == Download) != (want == ActionDownload) {
		return oid, size, nil, NewStatusError(403, "%s is not allowed in a %s session", cmdOf(want), s.cfg.Operation)
	}
	st = s.objs[oid]
	if st == nil || st.action != want {
		return oid, size, nil, NewStatusError(404, "object was not offered for %s by a batch in this session", want)
	}
	if (haveSize || want != ActionDownload) && size != st.size {
		return oid, size, nil, NewStatusError(400, "size does not match the batch")
	}
	if st.refusal != nil {
		return oid, st.size, st, st.refusal
	}
	return oid, st.size, st, nil
}

func cmdOf(a Action) string {
	if a == ActionDownload {
		return "get-object"
	}
	return "put-object and verify-object"
}

func (s *session) get(ctx context.Context, req *request) error {
	start := time.Now()
	oid, size, _, refusal := s.objectRequest(req, ActionDownload)
	if refusal == nil && req.end == pktDelim {
		refusal = NewStatusError(400, "get-object takes no data")
	}
	if refusal != nil {
		if err := s.drainRefused(req); err != nil {
			return err
		}
		code, result, werr := s.respondErr(refusal)
		s.object("get-object", oid, 0, 0, code, result, start)
		return werr
	}
	rc, err := s.cfg.Backend.Get(ctx, oid, size)
	if err != nil {
		code, result, werr := s.respondErr(err)
		s.object("get-object", oid, size, 0, code, result, start)
		return werr
	}
	defer rc.Close()
	n, err := s.stream(ctx, rc, oid, size)
	if err != nil {
		s.object("get-object", oid, size, n, 200, streamResult(ctx, err), start)
		_ = s.w.w.Flush() // what was sent stays sent; the stream is never terminated
		return fmt.Errorf("lfs: get-object %s: %w", oid, err)
	}
	s.object("get-object", oid, size, n, 200, ResultOK, start)
	return nil
}

// stream sends the 200 header and the object, verifying size and SHA-256. The last data packet is only sent once the
// whole object has been read and checked; on a mismatch the final flush-pkt is never sent.
func (s *session) stream(ctx context.Context, src io.Reader, oid string, size int64) (int64, error) {
	if err := s.w.line("status 200"); err != nil {
		return 0, err
	}
	if err := s.w.line("size=" + strconv.FormatInt(size, 10)); err != nil {
		return 0, err
	}
	if err := s.w.delim(); err != nil {
		return 0, err
	}
	h := sha256.New()
	var cur, prev []byte
	cur, prev = make([]byte, maxPktData), make([]byte, maxPktData)
	prevN := 0
	var total int64
	lr := io.LimitReader(src, size+1)
	for {
		n, err := io.ReadFull(lr, cur)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			// A failed read (the channel ended, the transfer was cancelled) discards what came with it and the
			// held packet: nothing is forwarded after the failure.
			return total + int64(n), err
		}
		if n > 0 {
			total += int64(n)
			if total > size {
				return total, ErrMismatch
			}
			h.Write(cur[:n])
			if prevN > 0 {
				if cerr := ctx.Err(); cerr != nil {
					return total, cerr
				}
				if werr := s.w.data(prev[:prevN]); werr != nil {
					return total, &agentWriteError{werr}
				}
			}
			cur, prev = prev, cur
			prevN = n
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
	}
	if total != size || hex.EncodeToString(h.Sum(nil)) != oid {
		return total, ErrMismatch
	}
	if cerr := ctx.Err(); cerr != nil {
		return total, cerr
	}
	if prevN > 0 {
		if err := s.w.data(prev[:prevN]); err != nil {
			return total, &agentWriteError{err}
		}
	}
	if cerr := ctx.Err(); cerr != nil {
		return total, cerr
	}
	if err := s.w.flush(); err != nil {
		return total, &agentWriteError{err}
	}
	if err := s.w.w.Flush(); err != nil {
		return total, &agentWriteError{err}
	}
	return total, nil
}

func (s *session) put(ctx context.Context, req *request) error {
	start := time.Now()
	oid, size, st, refusal := s.objectRequest(req, ActionUpload)
	if refusal == nil && req.end != pktDelim && size != 0 {
		refusal = NewStatusError(400, "put-object needs object data")
	}
	if refusal != nil {
		if err := s.drainRefused(req); err != nil {
			return err
		}
		code, result, werr := s.respondErr(refusal)
		s.object("put-object", oid, 0, 0, code, result, start)
		return werr
	}
	body := &bodyReader{p: s.r, done: req.end != pktDelim}
	vr := newVerifyReader(body, oid, size)
	putErr := s.cfg.Backend.Put(ctx, oid, size, vr)
	if putErr == nil && !vr.verified() {
		// The backend did not read to the end: finish the check here, a mismatch fails the upload.
		_, _ = io.Copy(io.Discard, vr)
		if !vr.verified() {
			putErr = vr.err
			if putErr == nil {
				putErr = ErrMismatch
			}
		}
	}
	if vr.err != nil && errors.Is(vr.err, ErrMismatch) {
		putErr = ErrMismatch
	}
	// Resynchronise: discard the rest of the data (a body that is too long, or one the backend stopped reading).
	if !body.done {
		if body.err != nil {
			// The agent's stream failed (or the session was ended) inside the data: no status can be sent.
			s.object("put-object", oid, size, body.read, 0, ResultAborted, start)
			return body.err
		}
		if err := s.r.drain(s.cfg.MaxObjectBytes + drainSlack); err != nil {
			return err
		}
	}
	if putErr != nil {
		code, result, werr := s.respondErr(putErr)
		s.object("put-object", oid, size, body.read, code, result, start)
		return werr
	}
	st.uploaded = true
	s.object("put-object", oid, size, body.read, 200, ResultOK, start)
	return s.ok()
}

func (s *session) verify(ctx context.Context, req *request) error {
	start := time.Now()
	oid, size, st, refusal := s.objectRequest(req, ActionUpload)
	if refusal == nil && req.end == pktDelim {
		refusal = NewStatusError(400, "verify-object takes no data")
	}
	if refusal == nil && !st.uploaded {
		refusal = NewStatusError(409, "object was not uploaded in this session")
	}
	if refusal != nil {
		if err := s.drainRefused(req); err != nil {
			return err
		}
		code, result, werr := s.respondErr(refusal)
		s.object("verify-object", oid, 0, 0, code, result, start)
		return werr
	}
	if err := s.cfg.Backend.Verify(ctx, oid, size); err != nil {
		code, result, werr := s.respondErr(err)
		s.object("verify-object", oid, size, 0, code, result, start)
		return werr
	}
	s.object("verify-object", oid, size, 0, 200, ResultOK, start)
	return s.ok()
}
