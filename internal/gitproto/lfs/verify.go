package lfs

import (
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
)

// verifyReader passes through exactly size bytes whose SHA-256 is oid. It always holds back the last byte until the
// whole body has been read and checked, so a mismatch is reported before the consumer has seen the end of the data
// (an HTTP upload with a Content-Length then fails instead of completing). It fails with ErrMismatch when the body
// is too long, too short or has another digest.
type verifyReader struct {
	src   io.Reader
	size  int64
	oid   string
	h     hash.Hash
	total int64

	buf     []byte
	pending []byte
	held    bool
	heldB   byte
	final   bool
	err     error
}

func newVerifyReader(src io.Reader, oid string, size int64) *verifyReader {
	return &verifyReader{src: src, size: size, oid: oid, h: sha256.New(), buf: make([]byte, 32<<10)}
}

// verified reports whether the body was read to its end and matched.
func (v *verifyReader) verified() bool { return v.final && v.err == nil }

func (v *verifyReader) fail(err error) (int, error) {
	v.err = err
	v.pending = nil
	return 0, err
}

func (v *verifyReader) Read(p []byte) (int, error) {
	if len(v.pending) > 0 {
		n := copy(p, v.pending)
		v.pending = v.pending[n:]
		return n, nil
	}
	if v.err != nil {
		return 0, v.err
	}
	if v.final {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	for {
		off := 0
		if v.held {
			v.buf[0] = v.heldB
			off = 1
		}
		n, err := v.src.Read(v.buf[off:])
		v.total += int64(n)
		if v.total > v.size {
			return v.fail(ErrMismatch)
		}
		v.h.Write(v.buf[off : off+n])
		k := off + n
		if err == io.EOF {
			if v.total != v.size || hex.EncodeToString(v.h.Sum(nil)) != v.oid {
				return v.fail(ErrMismatch)
			}
			v.final, v.held = true, false
			if k == 0 {
				return 0, io.EOF
			}
			v.pending = v.buf[:k]
			break
		}
		if err != nil {
			return v.fail(err)
		}
		if k <= 1 {
			v.held = k == 1
			v.heldB = v.buf[0]
			continue
		}
		v.pending = v.buf[:k-1]
		v.heldB = v.buf[k-1]
		v.held = true
		break
	}
	n := copy(p, v.pending)
	v.pending = v.pending[n:]
	return n, nil
}
