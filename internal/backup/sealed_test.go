package backup

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/aurimasniekis/go-hallpass/internal/keyring"
	"github.com/aurimasniekis/go-hallpass/internal/s3client"
)

func testKEK(t testing.TB) *keyring.LocalKEK {
	t.Helper()
	k, err := keyring.GenerateKEK()
	if err != nil {
		t.Fatal(err)
	}
	w, err := keyring.NewLocalKEK(k)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func seal(t testing.TB, kek keyring.KeyWrapper, data []byte, kind, id string) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := Seal(&b, bytes.NewReader(data), kek, kind, id); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func open(kek keyring.KeyWrapper, sealed []byte, kind, id string) ([]byte, error) {
	r, _, err := OpenSealed(bytes.NewReader(sealed), kek, kind, id)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func TestSealedRoundTrip(t *testing.T) {
	kek := testKEK(t)
	for _, n := range []int{0, 1, sealedFrameMax - 1, sealedFrameMax, sealedFrameMax + 1, 3 * sealedFrameMax, 3*sealedFrameMax + 7} {
		data := make([]byte, n)
		_, _ = rand.Read(data)
		sealed := seal(t, kek, data, SealedKindDatabase, "bkp_1")
		if bytes.Contains(sealed, data[:min(n, 64)]) && n >= 16 {
			t.Fatalf("%d bytes: plaintext visible in the sealed object", n)
		}
		got, err := open(kek, sealed, SealedKindDatabase, "bkp_1")
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%d bytes: round trip %v (%d bytes back)", n, err, len(got))
		}
	}
}

func TestSealedRejects(t *testing.T) {
	kek := testKEK(t)
	data := make([]byte, 2*sealedFrameMax+100)
	_, _ = rand.Read(data)
	sealed := seal(t, kek, data, SealedKindDatabase, "bkp_1")

	if _, err := open(testKEK(t), sealed, SealedKindDatabase, "bkp_1"); !errors.Is(err, ErrKEKMismatch) {
		t.Errorf("other KEK: %v", err)
	}
	if _, err := open(kek, sealed, SealedKindManifest, "bkp_1"); !errors.Is(err, ErrSealed) {
		t.Errorf("wrong kind: %v", err)
	}
	if _, err := open(kek, sealed, SealedKindDatabase, "bkp_2"); !errors.Is(err, ErrSealed) {
		t.Errorf("wrong backup: %v", err)
	}
	// Truncation at every frame boundary region and mid-frame.
	for _, cut := range []int{10, len(SealedMagic) + 4 + 20, len(sealed) - 1, len(sealed) - 16, len(sealed) - 200, len(sealed) / 2} {
		if _, err := open(kek, sealed[:cut], SealedKindDatabase, "bkp_1"); !errors.Is(err, ErrSealed) {
			t.Errorf("truncated at %d of %d accepted: %v", cut, len(sealed), err)
		}
	}
	// Dropping the final frame entirely (cut exactly after the second full frame).
	full := len(SealedMagic) + 4 + headerLen(sealed) + 2*(4+sealedFrameMax+16)
	if _, err := open(kek, sealed[:full], SealedKindDatabase, "bkp_1"); !errors.Is(err, ErrSealed) {
		t.Errorf("missing final frame accepted: %v", err)
	}
	if _, err := open(kek, append(append([]byte(nil), sealed...), 0), SealedKindDatabase, "bkp_1"); !errors.Is(err, ErrSealed) {
		t.Errorf("trailing data accepted: %v", err)
	}
	for _, pos := range []int{len(SealedMagic) + 4 + 3, len(sealed) / 3, len(sealed) - 5} {
		bad := append([]byte(nil), sealed...)
		bad[pos] ^= 0x40
		if _, err := open(kek, bad, SealedKindDatabase, "bkp_1"); err == nil {
			t.Errorf("bit flip at %d accepted", pos)
		}
	}
	// A wrapped key copied into another object's header does not open it (the AAD names the backup).
	other := seal(t, kek, []byte("x"), SealedKindDatabase, "bkp_2")
	swapped := append(append([]byte(nil), other[:len(SealedMagic)+4+headerLen(other)]...), sealed[len(SealedMagic)+4+headerLen(sealed):]...)
	if _, err := open(kek, swapped, SealedKindDatabase, "bkp_2"); err == nil {
		t.Error("frames of one object opened under another object's header")
	}
}

func headerLen(sealed []byte) int {
	return int(sealed[len(SealedMagic)])<<24 | int(sealed[len(SealedMagic)+1])<<16 | int(sealed[len(SealedMagic)+2])<<8 | int(sealed[len(SealedMagic)+3])
}

// sealRaw seals payload as it is under the given header version and comp (a test helper that bypasses the compressor).
func sealRaw(t testing.TB, kek keyring.KeyWrapper, payload []byte, version int, comp *string, kind, id string) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := sealObject(&b, bytes.NewReader(payload), kek, kind, id, version, comp); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func sealV2(t testing.TB, kek keyring.KeyWrapper, data []byte, kind, id string) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := SealCompressed(&b, bytes.NewReader(data), kek, kind, id); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func zstdBytes(t testing.TB, data []byte, opts ...zstd.EOption) []byte {
	t.Helper()
	var b bytes.Buffer
	w, err := zstd.NewWriter(&b, opts...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// mutateHeader rewrites the header JSON of a sealed object with fn and leaves the frames as they are.
func mutateHeader(t testing.TB, sealed []byte, fn func(map[string]any)) []byte {
	t.Helper()
	hl := headerLen(sealed)
	start := len(SealedMagic) + 4
	var m map[string]any
	if err := json.Unmarshal(sealed[start:start+hl], &m); err != nil {
		t.Fatal(err)
	}
	fn(m)
	nh, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	out := append([]byte(SealedMagic), byte(len(nh)>>24), byte(len(nh)>>16), byte(len(nh)>>8), byte(len(nh)))
	out = append(out, nh...)
	return append(out, sealed[start+hl:]...)
}

func headerOf(t testing.TB, sealed []byte) map[string]any {
	t.Helper()
	var m map[string]any
	start := len(SealedMagic) + 4
	if err := json.Unmarshal(sealed[start:start+headerLen(sealed)], &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestSealedV2RoundTrip(t *testing.T) {
	kek := testKEK(t)
	compressible := bytes.Repeat([]byte("hallpass audit row 0123456789abcdef\n"), 20000)
	random := make([]byte, 3*sealedFrameMax+7)
	_, _ = rand.Read(random)
	for name, data := range map[string][]byte{"empty": nil, "one byte": {7}, "compressible": compressible, "random": random} {
		sealed := sealV2(t, kek, data, SealedKindDatabase, "bkp_1")
		h := headerOf(t, sealed)
		if h["v"] != float64(2) || h["comp"] != "zstd" {
			t.Fatalf("%s: header %v", name, h)
		}
		got, err := open(kek, sealed, SealedKindDatabase, "bkp_1")
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%s: round trip %v (%d bytes back, want %d)", name, err, len(got), len(data))
		}
	}
	if sealed := sealV2(t, kek, compressible, SealedKindDatabase, "bkp_1"); len(sealed) > len(compressible)/10 {
		t.Errorf("compressible input sealed to %d of %d bytes", len(sealed), len(compressible))
	}
}

// A v1 object (a manifest, or a database snapshot made before ADR-0071) stays readable and carries no comp.
func TestSealedV1StillReadable(t *testing.T) {
	kek := testKEK(t)
	data := bytes.Repeat([]byte("old backup "), 20000)
	sealed := seal(t, kek, data, SealedKindDatabase, "bkp_1")
	h := headerOf(t, sealed)
	if _, ok := h["comp"]; h["v"] != float64(1) || ok {
		t.Fatalf("v1 header %v", h)
	}
	got, err := open(kek, sealed, SealedKindDatabase, "bkp_1")
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("v1 read: %v", err)
	}
}

func TestSealedHeaderTampering(t *testing.T) {
	kek := testKEK(t)
	data := bytes.Repeat([]byte("row "), 50000)
	v2 := sealV2(t, kek, data, SealedKindDatabase, "bkp_1")
	v1 := seal(t, kek, data, SealedKindDatabase, "bkp_1")

	// Headers a reader refuses at once: members that do not belong to the version.
	for name, obj := range map[string][]byte{
		"v2 without comp":  mutateHeader(t, v2, func(m map[string]any) { delete(m, "comp") }),
		"v2 comp none":     mutateHeader(t, v2, func(m map[string]any) { m["comp"] = "none" }),
		"v2 comp empty":    mutateHeader(t, v2, func(m map[string]any) { m["comp"] = "" }),
		"v2 comp other":    mutateHeader(t, v2, func(m map[string]any) { m["comp"] = "gzip" }),
		"v1 with comp":     mutateHeader(t, v1, func(m map[string]any) { m["comp"] = "zstd" }),
		"v1 with comp nil": mutateHeader(t, v1, func(m map[string]any) { m["comp"] = nil }),
		"v0":               mutateHeader(t, v1, func(m map[string]any) { m["v"] = 0 }),
		"unknown member":   mutateHeader(t, v2, func(m map[string]any) { m["extra"] = 1 }),
	} {
		_, err := open(kek, obj, SealedKindDatabase, "bkp_1")
		if !errors.Is(err, ErrSealed) {
			t.Errorf("%s: %v", name, err)
		}
		// The comp members are refused by the comp check itself, not by some later failure.
		if name == "v1 with comp" || strings.HasPrefix(name, "v2 ") && name != "v2 as v1" {
			if err == nil || !strings.Contains(err.Error(), "(comp)") {
				t.Errorf("%s: expected the (comp) header error, got %v", name, err)
			}
		}
	}

	// A downgrade or upgrade that is a valid header still fails, at frame 0: the header is the AAD.
	for name, obj := range map[string][]byte{
		"v2 as v1":        mutateHeader(t, v2, func(m map[string]any) { m["v"] = 1; delete(m, "comp") }),
		"v1 as v2":        mutateHeader(t, v1, func(m map[string]any) { m["v"] = 2; m["comp"] = "zstd" }),
		"v1 salt changed": mutateHeader(t, v1, func(m map[string]any) { m["salt"] = m["wrapped_dek"].(string)[:24] }),
	} {
		if _, err := open(kek, obj, SealedKindDatabase, "bkp_1"); !errors.Is(err, ErrSealed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Re-encoding the header (member order) changes H, so frame 0 does not authenticate.
	if _, err := open(kek, mutateHeader(t, v2, func(map[string]any) {}), SealedKindDatabase, "bkp_1"); !errors.Is(err, ErrSealed) {
		t.Errorf("re-encoded header: %v", err)
	}
	// Control: the untouched object opens.
	if _, err := open(kek, v2, SealedKindDatabase, "bkp_1"); err != nil {
		t.Fatal(err)
	}
}

func TestSealedUnsupportedVersion(t *testing.T) {
	kek := testKEK(t)
	sealed := sealV2(t, kek, []byte("x"), SealedKindDatabase, "bkp_1")
	for _, v := range []int{3, 9, 1000} {
		obj := mutateHeader(t, sealed, func(m map[string]any) { m["v"] = v; m["future_member"] = true })
		_, err := open(kek, obj, SealedKindDatabase, "bkp_1")
		if !errors.Is(err, ErrSealed) || !strings.Contains(err.Error(), "unsupported HPBAK1 header version") {
			t.Errorf("v%d: %v", v, err)
		}
	}
}

// padToFrame appends a skippable zstd frame so the stream is exactly one 64 KiB sealed frame long. The zstd decoder
// may then finish at the end of a sealed frame and not read the frames after it; this is a best effort and whether
// the library does so is not asserted here: TestZstdReaderDrainsAfterDecoderEnd pins the drain independently of it.
func padToFrame(t testing.TB, stream []byte) []byte {
	t.Helper()
	if len(stream) > sealedFrameMax-8 {
		t.Fatalf("stream of %d bytes does not fit one frame", len(stream))
	}
	return append(append([]byte(nil), stream...), skippable(sealedFrameMax-len(stream)-8)...)
}

func skippable(n int) []byte {
	return append([]byte{0x50, 0x2a, 0x4d, 0x18, byte(n), byte(n >> 8), byte(n >> 16), byte(n >> 24)}, make([]byte, n)...)
}

// The v2 reader must drain the sealed stream to EOF after the zstd end (ADR-0071).
func TestSealedV2TruncationAndTrailingData(t *testing.T) {
	kek := testKEK(t)
	data := bytes.Repeat([]byte("hallpass "), 5000)
	comp := sealedCompZstd
	// One full sealed frame holding the zstd stream, then a final frame holding only a skippable zstd frame.
	payload := append(padToFrame(t, zstdBytes(t, data)), skippable(12)...)
	sealed := sealRaw(t, kek, payload, sealedVersion2, &comp, SealedKindDatabase, "bkp_1")
	got, err := open(kek, sealed, SealedKindDatabase, "bkp_1")
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("padded control: %v", err)
	}

	// Drop the final sealed frame: the zstd stream is complete, the sealed stream is not.
	end := len(SealedMagic) + 4 + headerLen(sealed) + 4 + sealedFrameMax + 16
	if len(sealed) != end+4+16+20 {
		t.Fatalf("object is %d bytes, expected a full frame plus a final frame of 20 bytes (%d)", len(sealed), end+40)
	}
	if _, err := open(kek, sealed[:end], SealedKindDatabase, "bkp_1"); !errors.Is(err, ErrSealed) {
		t.Errorf("dropped final frame accepted: %v", err)
	}
	// Bytes after the final frame.
	if _, err := open(kek, append(append([]byte(nil), sealed...), 0), SealedKindDatabase, "bkp_1"); !errors.Is(err, ErrSealed) {
		t.Errorf("trailing byte accepted: %v", err)
	}
	// A whole extra frame after the final one.
	extra := sealRaw(t, kek, []byte("more"), sealedVersion2, &comp, SealedKindDatabase, "bkp_1")
	if _, err := open(kek, append(append([]byte(nil), sealed...), extra[len(SealedMagic)+4+headerLen(extra):]...), SealedKindDatabase, "bkp_1"); !errors.Is(err, ErrSealed) {
		t.Errorf("extra frame accepted: %v", err)
	}
	// Plaintext after the zstd end, inside the sealed stream.
	more := sealRaw(t, kek, append(zstdBytes(t, data), []byte("trailing plaintext")...), sealedVersion2, &comp, SealedKindDatabase, "bkp_1")
	if _, err := open(kek, more, SealedKindDatabase, "bkp_1"); !errors.Is(err, ErrSealed) {
		t.Errorf("data after the zstd stream accepted: %v", err)
	}
	// A compressed stream cut short inside a sealed object that is itself complete.
	z := zstdBytes(t, data)
	short := sealRaw(t, kek, z[:len(z)/2], sealedVersion2, &comp, SealedKindDatabase, "bkp_1")
	if _, err := open(kek, short, SealedKindDatabase, "bkp_1"); !errors.Is(err, ErrSealed) {
		t.Errorf("truncated zstd stream accepted: %v", err)
	}
	// Not zstd at all.
	junk := sealRaw(t, kek, []byte("this is not a zstd stream"), sealedVersion2, &comp, SealedKindDatabase, "bkp_1")
	if _, err := open(kek, junk, SealedKindDatabase, "bkp_1"); !errors.Is(err, ErrSealed) {
		t.Errorf("non-zstd payload accepted: %v", err)
	}
}

// zstdReader.drain must run when the decoder has already ended without touching the sealed stream: here the decoder
// reads its own complete stream and the sealed stream is left untouched (it holds data, then lacks a final frame).
func TestZstdReaderDrainsAfterDecoderEnd(t *testing.T) {
	kek := testKEK(t)
	build := func(sealed []byte) *zstdReader {
		r, _, err := OpenSealed(bytes.NewReader(sealed), kek, SealedKindDatabase, "bkp_1")
		if err != nil {
			t.Fatal(err)
		}
		// Reading the plain (v1) object through a decoder-independent path: the zstdReader is built by hand.
		sr, ok := r.(*sealedReader)
		if !ok {
			t.Fatalf("reader is %T", r)
		}
		zr, err := zstd.NewReader(bytes.NewReader(zstdBytes(t, []byte("done"))), zstd.WithDecoderConcurrency(1))
		if err != nil {
			t.Fatal(err)
		}
		return &zstdReader{sr: sr, zr: zr}
	}
	// The sealed stream still holds data: the end of the decoder must be refused.
	z := build(seal(t, kek, []byte("unread plaintext"), SealedKindDatabase, "bkp_1"))
	if _, err := io.Copy(io.Discard, z); !errors.Is(err, ErrSealed) || !strings.Contains(err.Error(), "data after the end") {
		t.Errorf("data left in the sealed stream: %v", err)
	}
	// A sealed stream cut inside its frames must surface its truncation error, not io.EOF.
	sealed := seal(t, kek, bytes.Repeat([]byte{1}, 3*sealedFrameMax), SealedKindDatabase, "bkp_1")
	z = build(sealed[:len(sealed)-30])
	if _, err := io.Copy(io.Discard, z); !errors.Is(err, ErrSealed) {
		t.Errorf("truncated sealed stream: %v", err)
	}
	// A complete, empty sealed stream drains cleanly to EOF.
	z = build(seal(t, kek, nil, SealedKindDatabase, "bkp_1"))
	if _, err := io.Copy(io.Discard, z); err != nil {
		t.Errorf("empty sealed stream: %v", err)
	}
}

// downloadFile must stop writing at the manifest size plus one byte, not after a whole decompression bomb.
type bombStore struct{ obj []byte }

func (b bombStore) Put(context.Context, string, io.Reader, int64, string) error { return nil }
func (b bombStore) Get(context.Context, string) (io.ReadCloser, int64, error) {
	return io.NopCloser(bytes.NewReader(b.obj)), int64(len(b.obj)), nil
}
func (b bombStore) List(context.Context, string) ([]s3client.Object, error) { return nil, nil }
func (b bombStore) Delete(context.Context, string) error                    { return nil }

func TestDownloadFileCapsOutputAtSizePlusOne(t *testing.T) {
	kek := testKEK(t)
	bomb := sealV2(t, kek, make([]byte, 64<<20), SealedKindDatabase, "bkp_1")
	dst := filepath.Join(t.TempDir(), "db", "snapshot.db")
	f := File{Path: "snapshot.db", Object: "o", Kind: KindDatabase, Size: 1000, SHA256: strings.Repeat("0", 64)}
	err := downloadFile(context.Background(), bombStore{bomb}, kek, "", "bkp_1", f, dst)
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("bomb: %v", err)
	}
	st, serr := os.Stat(dst)
	if serr != nil {
		t.Fatal(serr)
	}
	if st.Size() != f.Size+1 {
		t.Errorf("wrote %d bytes, want exactly size+1 = %d", st.Size(), f.Size+1)
	}
}

func TestSealedV2TruncationEverywhere(t *testing.T) {
	kek := testKEK(t)
	data := make([]byte, 3*sealedFrameMax)
	_, _ = rand.Read(data)
	sealed := sealV2(t, kek, data, SealedKindDatabase, "bkp_1")
	for _, cut := range []int{len(sealed) - 1, len(sealed) - 20, len(sealed) - 21, len(sealed) / 2, len(SealedMagic) + 4 + headerLen(sealed) + 4} {
		if _, err := open(kek, sealed[:cut], SealedKindDatabase, "bkp_1"); !errors.Is(err, ErrSealed) {
			t.Errorf("cut at %d of %d accepted: %v", cut, len(sealed), err)
		}
	}
}

func TestSealedV2DecoderLimits(t *testing.T) {
	kek := testKEK(t)
	comp := sealedCompZstd
	data := bytes.Repeat([]byte("window "), 400000)
	// A window above the limit is refused.
	big := sealRaw(t, kek, zstdBytes(t, data, zstd.WithWindowSize(64<<20)), sealedVersion2, &comp, SealedKindDatabase, "bkp_1")
	if _, err := open(kek, big, SealedKindDatabase, "bkp_1"); !errors.Is(err, ErrSealed) {
		t.Errorf("window of 64 MiB accepted: %v", err)
	}
	// The writer's own window is accepted.
	ok := sealRaw(t, kek, zstdBytes(t, data, zstd.WithWindowSize(sealedZstdWindow)), sealedVersion2, &comp, SealedKindDatabase, "bkp_1")
	if got, err := open(kek, ok, SealedKindDatabase, "bkp_1"); err != nil || !bytes.Equal(got, data) {
		t.Errorf("window of 8 MiB: %v", err)
	}
	// An output cap on the reader (as downloadFile applies) stops a bomb: 64 MiB of zeros is a few KiB sealed.
	bomb := sealV2(t, kek, make([]byte, 64<<20), SealedKindDatabase, "bkp_1")
	if len(bomb) > 1<<20 {
		t.Fatalf("bomb is %d bytes", len(bomb))
	}
	r, _, err := OpenSealed(bytes.NewReader(bomb), kek, SealedKindDatabase, "bkp_1")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := io.Copy(io.Discard, io.LimitReader(r, 1<<20)); err != nil || n != 1<<20 {
		t.Errorf("capped read: %d, %v", n, err)
	}
}

func FuzzOpenSealed(f *testing.F) {
	kek := testKEK(f)
	f.Add(seal(f, kek, []byte("hello"), SealedKindManifest, "bkp_1"))
	f.Add(seal(f, kek, nil, SealedKindManifest, "bkp_1"))
	f.Add(sealV2(f, kek, []byte("hello hello hello"), SealedKindDatabase, "bkp_1"))
	f.Add([]byte(SealedMagic))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, _, err := OpenSealed(bytes.NewReader(b), kek, "", "")
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(r, 1<<20))
	})
}
