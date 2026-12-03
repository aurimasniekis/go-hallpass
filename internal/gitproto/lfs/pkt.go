package lfs

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

const (
	// maxPktTotal is the largest pkt-line including its 4 hex digits header. The proposal allows up to 65519; git
	// writes up to 65520, which is accepted too.
	maxPktTotal = 65520
	// maxPktData is the largest payload.
	maxPktData = maxPktTotal - 4
	// maxTextLine bounds command and argument lines.
	maxTextLine = 4096
)

// ErrProtocol is wrapped by every error that ends a session because the peer broke the protocol framing.
var ErrProtocol = errors.New("lfs: protocol error")

func protoErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrProtocol, fmt.Sprintf(format, args...))
}

type pktKind int

const (
	pktData pktKind = iota
	pktFlush
	pktDelim
)

// pktReader reads pkt-lines with a bound on every one of them.
type pktReader struct {
	r   *bufio.Reader
	buf []byte
}

func newPktReader(r io.Reader) *pktReader {
	return &pktReader{r: bufio.NewReaderSize(r, 64<<10), buf: make([]byte, maxPktData)}
}

// next reads one packet. The payload is valid until the next call. maxPayload bounds the payload (at most
// maxPktData) and is checked before the payload is read. io.EOF is returned only for a stream that ends exactly
// between packets.
func (p *pktReader) next(maxPayload int) (pktKind, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(p.r, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return 0, nil, io.EOF
		}
		return 0, nil, protoErr("truncated pkt-line header")
	}
	n := 0
	for _, c := range hdr {
		switch {
		case c >= '0' && c <= '9':
			n = n<<4 | int(c-'0')
		case c >= 'a' && c <= 'f':
			n = n<<4 | int(c-'a'+10)
		default:
			return 0, nil, protoErr("invalid pkt-line header")
		}
	}
	switch {
	case n == 0:
		return pktFlush, nil, nil
	case n == 1:
		return pktDelim, nil, nil
	case n < 4:
		return 0, nil, protoErr("reserved pkt-line type %d", n)
	case n > maxPktTotal:
		return 0, nil, protoErr("pkt-line too long")
	}
	n -= 4
	if maxPayload > maxPktData {
		maxPayload = maxPktData
	}
	if n > maxPayload {
		return 0, nil, protoErr("pkt-line too long (%d bytes, limit %d)", n, maxPayload)
	}
	if _, err := io.ReadFull(p.r, p.buf[:n]); err != nil {
		return 0, nil, protoErr("truncated pkt-line")
	}
	return pktData, p.buf[:n], nil
}

// text returns a text packet's payload without its optional trailing LF, checking that it is printable.
func text(b []byte) (string, error) {
	if n := len(b); n > 0 && b[n-1] == '\n' {
		b = b[:n-1]
	}
	if !validText(b) {
		return "", protoErr("invalid characters in a text line")
	}
	return string(b), nil
}

func validText(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	for _, c := range b {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// drain discards packets up to and including the next flush-pkt, reading at most limit payload bytes in total.
func (p *pktReader) drain(limit int64) error {
	for {
		kind, b, err := p.next(maxPktData)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return protoErr("stream ended inside a request")
			}
			return err
		}
		if kind == pktFlush {
			return nil
		}
		limit -= int64(len(b))
		if limit < 0 {
			return protoErr("request data exceeds the limit")
		}
	}
}

// pktWriter writes pkt-lines to a buffered writer.
type pktWriter struct{ w *bufio.Writer }

func (p pktWriter) data(b []byte) error {
	if len(b) > maxPktData {
		return fmt.Errorf("lfs: internal error: packet of %d bytes", len(b))
	}
	var hdr [4]byte
	const hexd = "0123456789abcdef"
	n := len(b) + 4
	hdr[0], hdr[1], hdr[2], hdr[3] = hexd[n>>12&15], hexd[n>>8&15], hexd[n>>4&15], hexd[n&15]
	if _, err := p.w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := p.w.Write(b)
	return err
}

func (p pktWriter) line(s string) error { return p.data([]byte(s + "\n")) }
func (p pktWriter) flush() error        { _, err := p.w.WriteString("0000"); return err }
func (p pktWriter) delim() error        { _, err := p.w.WriteString("0001"); return err }

// bodyReader reads the binary data packets of a request (up to its flush-pkt) as a byte stream.
type bodyReader struct {
	p    *pktReader
	cur  []byte
	done bool
	read int64
	err  error
}

func (b *bodyReader) Read(out []byte) (int, error) {
	for len(b.cur) == 0 {
		if b.err != nil {
			return 0, b.err
		}
		if b.done {
			return 0, io.EOF
		}
		kind, data, err := b.p.next(maxPktData)
		switch {
		case err != nil:
			if errors.Is(err, io.EOF) {
				err = protoErr("stream ended inside object data")
			}
			b.err = err
			return 0, err
		case kind == pktFlush:
			b.done = true
		case kind == pktDelim:
			b.err = protoErr("unexpected delim-pkt inside object data")
			return 0, b.err
		default:
			b.cur = data
		}
	}
	n := copy(out, b.cur)
	b.cur = b.cur[n:]
	b.read += int64(n)
	return n, nil
}
