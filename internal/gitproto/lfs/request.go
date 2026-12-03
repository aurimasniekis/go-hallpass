package lfs

import (
	"errors"
	"io"
	"strconv"
	"strings"
)

const (
	maxArgLines    = 32
	maxArgKeyLen   = 64
	maxCommandName = 32
)

// request is one command with its argument lines. The data part (after a delim-pkt) is not read.
type request struct {
	name string
	// arg is the text after the command name ("" when there is none).
	arg  string
	args []string
	// end is how the header part ended: pktFlush (no data) or pktDelim (data follows).
	end pktKind
}

// readRequest reads a command line and its argument lines up to the flush-pkt or delim-pkt. Every error is a
// framing violation (io.EOF only for a stream that ends between requests).
func readRequest(p *pktReader) (*request, error) {
	kind, b, err := p.next(maxTextLine)
	if err != nil {
		return nil, err
	}
	if kind != pktData {
		return nil, protoErr("expected a command, got a flush or delim packet")
	}
	line, err := text(b)
	if err != nil {
		return nil, err
	}
	name, arg, _ := strings.Cut(line, " ")
	if name == "" || len(name) > maxCommandName || !isToken(name) {
		return nil, protoErr("malformed command")
	}
	req := &request{name: name, arg: arg}
	for {
		kind, b, err := p.next(maxTextLine)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, protoErr("stream ended inside a request")
			}
			return nil, err
		}
		if kind != pktData {
			req.end = kind
			return req, nil
		}
		if len(req.args) >= maxArgLines {
			return nil, protoErr("too many argument lines")
		}
		line, err := text(b)
		if err != nil {
			return nil, err
		}
		req.args = append(req.args, line)
	}
}

func isToken(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func isKey(s string) bool {
	if s == "" || len(s) > maxArgKeyLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// parseArgs turns "key=value" lines into a map. Duplicate keys and lines without "=" are refused.
func parseArgs(lines []string) (map[string]string, error) {
	m := make(map[string]string, len(lines))
	for _, l := range lines {
		k, v, ok := strings.Cut(l, "=")
		if !ok || !isKey(k) {
			return nil, NewStatusError(400, "malformed argument")
		}
		if _, dup := m[k]; dup {
			return nil, NewStatusError(400, "duplicate argument %q", k)
		}
		m[k] = v
	}
	return m, nil
}

// validOID reports whether s is 64 lowercase hex characters (SHA-256).
func validOID(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// parseSize parses a canonical non-negative decimal int64.
func parseSize(s string) (int64, bool) {
	if s == "" || len(s) > 19 || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}
