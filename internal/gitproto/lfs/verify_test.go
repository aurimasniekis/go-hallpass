package lfs

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestVerifyReader(t *testing.T) {
	for _, n := range []int{0, 1, 2, 3, 100, 32<<10 - 1, 32 << 10, 32<<10 + 1, 100000} {
		data := bytes.Repeat([]byte{'q'}, n)
		oid := oidOf(data)
		for name, wrap := range map[string]func(io.Reader) io.Reader{
			"plain":   func(r io.Reader) io.Reader { return r },
			"onebyte": iotest.OneByteReader,
			"dataerr": iotest.DataErrReader,
			"half":    iotest.HalfReader,
		} {
			v := newVerifyReader(wrap(bytes.NewReader(data)), oid, int64(n))
			got, err := io.ReadAll(wrap2(v))
			if err != nil || !bytes.Equal(got, data) || !v.verified() {
				t.Fatalf("n=%d %s: err=%v len=%d verified=%v", n, name, err, len(got), v.verified())
			}
		}
	}
}

// wrap2 reads the verifyReader through small buffers too.
func wrap2(r io.Reader) io.Reader { return iotest.OneByteReader(r) }

func TestVerifyReaderHoldsBackTheLastByte(t *testing.T) {
	data := []byte(strings.Repeat("a", 1000))
	bad := append([]byte{}, data...)
	bad[999] = 'b'
	v := newVerifyReader(bytes.NewReader(bad), oidOf(data), 1000)
	got, err := io.ReadAll(v)
	if !errors.Is(err, ErrMismatch) || len(got) >= 1000 || v.verified() {
		t.Fatalf("len=%d err=%v", len(got), err)
	}
	// The error is sticky.
	if _, err := v.Read(make([]byte, 10)); !errors.Is(err, ErrMismatch) {
		t.Fatalf("second read: %v", err)
	}
}

func TestVerifyReaderSizes(t *testing.T) {
	data := []byte("abcdef")
	oid := oidOf(data)
	for name, tc := range map[string]struct {
		body []byte
		size int64
	}{
		"short": {data[:5], 6}, "long": {append(append([]byte{}, data...), 'g'), 6}, "empty": {nil, 6},
	} {
		v := newVerifyReader(bytes.NewReader(tc.body), oid, tc.size)
		if _, err := io.ReadAll(v); !errors.Is(err, ErrMismatch) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestVerifyReaderPropagatesSourceError(t *testing.T) {
	boom := errors.New("boom")
	v := newVerifyReader(io.MultiReader(strings.NewReader("abc"), iotest.ErrReader(boom)), oidOf([]byte("abcdef")), 6)
	if _, err := io.ReadAll(v); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
}
