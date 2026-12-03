package gitproto

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// pobj is one object of a hand-built pack: a plain object (typ commit, tree, blob or tag), a REF_DELTA against the
// binary ID ref, or an OFS_DELTA against the entry with index ofs.
type pobj struct {
	typ  int
	data []byte
	ref  []byte
	ofs  int
}

func plain(typ int, data []byte) pobj { return pobj{typ: typ, data: data} }
func refDelta(base string, delta []byte) pobj {
	return pobj{typ: objRefDelta, data: delta, ref: mustHex(base)}
}
func ofsDelta(baseIndex int, delta []byte) pobj {
	return pobj{typ: objOfsDelta, data: delta, ofs: baseIndex}
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// buildPack builds a version 2 pack of objs with a checksum of hashLen bytes.
func buildPack(hashLen int, objs ...pobj) []byte {
	var b bytes.Buffer
	b.WriteString("PACK")
	_ = binary.Write(&b, binary.BigEndian, uint32(2))
	_ = binary.Write(&b, binary.BigEndian, uint32(len(objs))) //nolint:gosec // test input
	offsets := make([]int, len(objs))
	for i, o := range objs {
		offsets[i] = b.Len()
		size := len(o.data)
		hdr := byte(o.typ<<4) | byte(size&0x0f)
		size >>= 4
		for size > 0 {
			b.WriteByte(hdr | 0x80)
			hdr = byte(size & 0x7f)
			size >>= 7
		}
		b.WriteByte(hdr)
		switch o.typ {
		case objOfsDelta:
			rel := offsets[i] - offsets[o.ofs]
			var buf [16]byte
			pos := len(buf) - 1
			buf[pos] = byte(rel & 0x7f)
			for rel >>= 7; rel > 0; rel >>= 7 {
				rel--
				pos--
				buf[pos] = 0x80 | byte(rel&0x7f)
			}
			b.Write(buf[pos:])
		case objRefDelta:
			b.Write(o.ref)
		}
		zw := zlib.NewWriter(&b)
		_, _ = zw.Write(o.data)
		_ = zw.Close()
	}
	h := newHash(hashLen)
	_, _ = h.Write(b.Bytes())
	return h.Sum(b.Bytes())
}

func appendDeltaSize(b []byte, n int) []byte {
	for {
		c := byte(n & 0x7f)
		if n >>= 7; n > 0 {
			b = append(b, c|0x80)
			continue
		}
		return append(b, c)
	}
}

func appendCopy(b []byte, off, n int) []byte {
	cmd := byte(0x80)
	var args []byte
	for i := range 4 {
		if v := byte(off >> (8 * i)); v != 0 {
			cmd |= 1 << i
			args = append(args, v)
		}
	}
	for i := range 2 {
		if v := byte(n >> (8 * i)); v != 0 {
			cmd |= 0x10 << i
			args = append(args, v)
		}
	}
	return append(append(b, cmd), args...)
}

// makeDelta encodes target as a git delta against base: copy the common prefix and suffix, insert the rest.
func makeDelta(base, target []byte) []byte {
	b := appendDeltaSize(appendDeltaSize(nil, len(base)), len(target))
	p := 0
	for p < len(base) && p < len(target) && base[p] == target[p] {
		p++
	}
	s := 0
	for s < len(base)-p && s < len(target)-p && base[len(base)-1-s] == target[len(target)-1-s] {
		s++
	}
	for off := 0; off < p; off += 0xffff {
		b = appendCopy(b, off, min(p-off, 0xffff))
	}
	for rest := target[p : len(target)-s]; len(rest) > 0; {
		n := min(len(rest), 127)
		b = append(append(b, byte(n)), rest[:n]...)
		rest = rest[n:]
	}
	for off := len(base) - s; off < len(base); off += 0xffff {
		b = appendCopy(b, off, min(len(base)-off, 0xffff))
	}
	return b
}

// typedID is the object ID of data stored as an object of type typ.
func typedID(hashLen int, typ string, data []byte) string {
	h := newHash(hashLen)
	_, _ = io.WriteString(h, typ+" "+strconv.Itoa(len(data))+"\x00")
	_, _ = h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

// commitObj is a commit with the given parents and message; its tree need not exist.
func commitObj(hashLen int, msg string, parents ...string) []byte {
	var b strings.Builder
	b.WriteString("tree " + strings.Repeat("4", 2*hashLen) + "\n")
	for _, p := range parents {
		b.WriteString("parent " + p + "\n")
	}
	b.WriteString(who + "\n\n" + msg + "\n")
	return []byte(b.String())
}

// recorder collects every commit added to a graph with its content.
type recorder map[string][]byte

func (r recorder) add(id string, data []byte) { r[id] = data }

func scanRec(t *testing.T, pack []byte, hashLen int) (*CommitGraph, recorder) {
	t.Helper()
	rec := recorder{}
	var fwd bytes.Buffer
	g, trailer, err := scanPack(bufio.NewReader(bytes.NewReader(pack)), &fwd, hashLen, rec.add)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(append(fwd.Bytes(), trailer...), pack) {
		t.Fatal("forwarded bytes plus withheld checksum differ from the pack")
	}
	return g, rec
}

var formats = []struct {
	name    string
	hashLen int
}{{"sha1", 20}, {"sha256", 32}}

func TestResolveWith(t *testing.T) {
	long := strings.Repeat(" with a long description that makes the commits similar", 8)
	for _, f := range formats {
		t.Run(f.name, func(t *testing.T) {
			h := f.hashLen
			id := func(c []byte) string { return objectID(h, c) }
			root := commitObj(h, "root"+long)
			old := commitObj(h, "old"+long, id(root)) // the host's tip: never in the pushed pack
			next := commitObj(h, "next"+long, id(old))
			next2 := commitObj(h, "next2"+long, id(next))
			oldObj := map[string]Object{id(old): {Type: "commit", Data: old}}

			t.Run("proven with the right base", func(t *testing.T) {
				g, rec := scanRec(t, buildPack(h, refDelta(id(old), makeDelta(old, next))), h)
				if got := g.AncestryOf(id(old), id(next)); got != Unknown || !g.Thin() {
					t.Fatalf("before = %s, thin %v", got, g.Thin())
				}
				if ids, ok := g.ThinBases(256); !ok || !slices.Equal(ids, []string{id(old)}) {
					t.Fatalf("ThinBases = %v, %v", ids, ok)
				}
				n, err := g.ResolveWith(oldObj)
				if err != nil || n != 1 {
					t.Fatalf("ResolveWith = %d, %v", n, err)
				}
				if got := g.AncestryOf(id(old), id(next)); got != FastForward {
					t.Fatalf("after = %s", got)
				}
				if _, ok := rec[id(old)]; ok {
					t.Fatal("the fetched base became a graph node")
				}
				if !g.Thin() {
					t.Fatal("Thin changed")
				}
				// Resolving again changes nothing.
				if n, err := g.ResolveWith(oldObj); n != 0 || err != nil {
					t.Fatalf("second ResolveWith = %d, %v", n, err)
				}
			})

			pack := buildPack(h, refDelta(id(old), makeDelta(old, next)))
			for name, bases := range map[string]map[string]Object{
				"no bases":                 nil,
				"content does not hash":    {id(old): {Type: "commit", Data: root}},
				"content altered":          {id(old): {Type: "commit", Data: append(bytes.Clone(old), ' ')}},
				"wrong type":               {id(old): {Type: "tree", Data: old}},
				"typed id of a tree":       {typedID(h, "tree", old): {Type: "tree", Data: old}},
				"upper-case id":            {strings.ToUpper(id(old)): {Type: "commit", Data: old}},
				"not a requested id":       {id(root): {Type: "commit", Data: root}},
				"other object format's id": {objectID(52-h, old): {Type: "commit", Data: old}},
			} {
				t.Run("ignored: "+name, func(t *testing.T) {
					g, rec := scanRec(t, pack, h)
					if n, err := g.ResolveWith(bases); n != 0 || err != nil {
						t.Fatalf("ResolveWith = %d, %v", n, err)
					}
					if got := g.AncestryOf(id(old), id(next)); got != Unknown {
						t.Fatalf("ancestry = %s", got)
					}
					if len(rec) != 0 {
						t.Fatalf("commits added: %d", len(rec))
					}
				})
			}

			t.Run("base equal to the update's new ID", func(t *testing.T) {
				// The host already has next; the agent claims old -> next and sends some delta against next. next
				// itself never becomes a node, so the claim is not proven.
				other := commitObj(h, "other"+long, id(old))
				g, rec := scanRec(t, buildPack(h, refDelta(id(next), makeDelta(next, other))), h)
				if n, err := g.ResolveWith(map[string]Object{id(next): {Type: "commit", Data: next}}); n != 1 || err != nil {
					t.Fatalf("ResolveWith = %d, %v", n, err)
				}
				if got := g.AncestryOf(id(old), id(next)); got != Unknown {
					t.Fatalf("old -> next = %s", got)
				}
				if _, ok := rec[id(next)]; ok {
					t.Fatal("the fetched base became a graph node")
				}
			})
			t.Run("base equal to the update's old ID, unrelated result", func(t *testing.T) {
				unrelated := commitObj(h, "unrelated root"+long)
				g, _ := scanRec(t, buildPack(h, refDelta(id(old), makeDelta(old, unrelated))), h)
				if n, err := g.ResolveWith(oldObj); n != 1 || err != nil {
					t.Fatalf("ResolveWith = %d, %v", n, err)
				}
				if got := g.AncestryOf(id(old), id(unrelated)); got == FastForward {
					t.Fatal("unrelated root proven")
				}
			})
			t.Run("crafted delta: claimed ID differs from the rebuilt commit", func(t *testing.T) {
				g, _ := scanRec(t, pack, h)
				if _, err := g.ResolveWith(oldObj); err != nil {
					t.Fatal(err)
				}
				claimed := id(commitObj(h, "what the agent claims"+long, id(old)))
				if got := g.AncestryOf(id(old), claimed); got != Unknown {
					t.Fatalf("claimed = %s", got)
				}
			})
			t.Run("late parent in the rebuilt commit", func(t *testing.T) {
				late := []byte("tree " + strings.Repeat("4", 2*h) + "\n" + who + "\nparent " + id(old) + "\n\nlate" + long + "\n")
				g, rec := scanRec(t, buildPack(h, refDelta(id(old), makeDelta(old, late))), h)
				if n, err := g.ResolveWith(oldObj); n != 1 || err != nil {
					t.Fatalf("ResolveWith = %d, %v", n, err)
				}
				if _, ok := rec[id(late)]; !ok {
					t.Fatal("not rebuilt")
				}
				if got := g.AncestryOf(id(old), id(late)); got != Unknown {
					t.Fatalf("late parent = %s", got)
				}
			})
			t.Run("REF_DELTA whose base comes later in the pack", func(t *testing.T) {
				g, _ := scanRec(t, buildPack(h, refDelta(id(next), makeDelta(next, next2)), plain(objCommit, next)), h)
				if got := g.AncestryOf(id(old), id(next2)); got != FastForward {
					t.Fatalf("ancestry = %s", got)
				}
				if ids, ok := g.ThinBases(256); g.Thin() || len(ids) != 0 || !ok {
					t.Fatalf("thin %v, bases %v", g.Thin(), ids)
				}
			})
			t.Run("REF_DELTA on another candidate", func(t *testing.T) {
				g, rec := scanRec(t, buildPack(h, refDelta(id(next), makeDelta(next, next2)), refDelta(id(old), makeDelta(old, next))), h)
				want := []string{id(next), id(old)}
				slices.Sort(want)
				if ids, ok := g.ThinBases(256); !ok || !slices.Equal(ids, want) {
					t.Fatalf("ThinBases = %v", ids)
				}
				if n, err := g.ResolveWith(oldObj); n != 2 || err != nil {
					t.Fatalf("ResolveWith = %d, %v", n, err)
				}
				if got := g.AncestryOf(id(old), id(next2)); got != FastForward {
					t.Fatalf("ancestry = %s", got)
				}
				if len(rec) != 2 {
					t.Fatalf("rebuilt %d", len(rec))
				}
			})
			t.Run("OFS_DELTA chained on a candidate", func(t *testing.T) {
				next3 := commitObj(h, "next3"+long, id(next2))
				g, _ := scanRec(t, buildPack(h, refDelta(id(old), makeDelta(old, next)), ofsDelta(0, makeDelta(next, next2)),
					ofsDelta(1, makeDelta(next2, next3))), h)
				if ids, _ := g.ThinBases(256); !slices.Equal(ids, []string{id(old)}) {
					t.Fatalf("ThinBases = %v", ids)
				}
				if n, err := g.ResolveWith(oldObj); n != 3 || err != nil {
					t.Fatalf("ResolveWith = %d, %v", n, err)
				}
				if got := g.AncestryOf(id(old), id(next3)); got != FastForward {
					t.Fatalf("ancestry = %s", got)
				}
			})
			t.Run("several candidates on one base", func(t *testing.T) {
				side := commitObj(h, "side"+long, id(old))
				merge := commitObj(h, "merge"+long, id(next), id(side))
				g, _ := scanRec(t, buildPack(h, refDelta(id(old), makeDelta(old, next)), refDelta(id(old), makeDelta(old, side)),
					plain(objCommit, merge)), h)
				if n, err := g.ResolveWith(oldObj); n != 2 || err != nil {
					t.Fatalf("ResolveWith = %d, %v", n, err)
				}
				if got := g.AncestryOf(id(old), id(merge)); got != FastForward {
					t.Fatalf("ancestry = %s", got)
				}
			})
			t.Run("delta that does not apply to the verified base", func(t *testing.T) {
				bad := makeDelta(root, next) // declares the size of root, not old
				g, _ := scanRec(t, buildPack(h, refDelta(id(old), bad)), h)
				if _, err := g.ResolveWith(oldObj); !errors.Is(err, ErrPack) {
					t.Fatalf("err = %v", err)
				}
				if got := g.AncestryOf(id(old), id(next)); got != Unknown {
					t.Fatalf("ancestry = %s", got)
				}
			})
			t.Run("tree base is never used", func(t *testing.T) {
				tree := []byte("100644 f\x00" + strings.Repeat("\x01", h))
				g, _ := scanRec(t, buildPack(h, refDelta(typedID(h, "tree", tree), makeDelta(tree, next))), h)
				if n, _ := g.ResolveWith(map[string]Object{typedID(h, "tree", tree): {Type: "tree", Data: tree}}); n != 0 {
					t.Fatalf("resolved %d", n)
				}
			})
		})
	}
}

func TestCandidateRetentionLimits(t *testing.T) {
	const h = 20
	id := func(c []byte) string { return objectID(h, c) }
	old := commitObj(h, "old")
	next := commitObj(h, "next", id(old))

	t.Run("delta declaring a result larger than a commit", func(t *testing.T) {
		big := appendDeltaSize(appendDeltaSize(nil, len(old)), maxCommitBytes+1)
		big = append(big, 1, 'x')
		g := scan(t, buildPack(h, refDelta(id(old), big)))
		if ids, ok := g.ThinBases(256); len(ids) != 0 || !ok || !g.Thin() {
			t.Fatalf("retained a large delta: %v, thin %v", ids, g.Thin())
		}
	})
	t.Run("delta declaring a source larger than a commit", func(t *testing.T) {
		big := appendDeltaSize(appendDeltaSize(nil, maxCommitBytes+1), len(next))
		big = append(big, 1, 'x')
		g := scan(t, buildPack(h, refDelta(id(old), big)))
		if ids, _ := g.ThinBases(256); len(ids) != 0 || !g.Thin() {
			t.Fatalf("retained: %v", ids)
		}
	})
	t.Run("candidate count", func(t *testing.T) {
		objs := make([]pobj, maxCandidates+1)
		for i := range objs {
			objs[i] = refDelta(id(old), makeDelta(old, commitObj(h, fmt.Sprintf("c%d", i), id(old))))
		}
		g := scan(t, buildPack(h, objs...))
		if g.res.cands != maxCandidates || g.res.pending != maxCandidates || g.complete {
			t.Fatalf("cands %d pending %d complete %v", g.res.cands, g.res.pending, g.complete)
		}
		n, err := g.ResolveWith(map[string]Object{id(old): {Type: "commit", Data: old}})
		if err != nil || n != maxCandidates {
			t.Fatalf("ResolveWith = %d, %v", n, err)
		}
		if g.AncestryOf(id(old), id(commitObj(h, "c0", id(old)))) != FastForward ||
			g.AncestryOf(id(old), id(commitObj(h, fmt.Sprintf("c%d", maxCandidates), id(old)))) != Unknown {
			t.Fatal("wrong candidates kept")
		}
	})
	t.Run("candidate bytes", func(t *testing.T) {
		filler := bytes.Repeat([]byte("x"), 900<<10)
		var objs []pobj
		for i := range maxCandidateData/len(filler) + 2 {
			objs = append(objs, refDelta(id(old), makeDelta(old, append(commitObj(h, fmt.Sprint(i), id(old)), filler...))))
		}
		g := scan(t, buildPack(h, objs...))
		if g.res.candData > maxCandidateData || g.res.cands >= len(objs) || g.complete {
			t.Fatalf("data %d cands %d of %d", g.res.candData, g.res.cands, len(objs))
		}
	})
	t.Run("ThinBases cap", func(t *testing.T) {
		var objs []pobj
		for i := range maxWants + 1 {
			b := commitObj(h, fmt.Sprintf("base %d", i))
			objs = append(objs, refDelta(id(b), makeDelta(b, commitObj(h, "x", id(b)))))
		}
		g := scan(t, buildPack(h, objs...))
		if ids, ok := g.ThinBases(256); ok || ids != nil {
			t.Fatalf("over the cap: %d ids, ok %v", len(ids), ok)
		}
		if ids, ok := g.ThinBases(1000); ok || ids != nil {
			t.Fatal("max above 256 not clamped")
		}
		g = scan(t, buildPack(h, objs[:3]...))
		if ids, ok := g.ThinBases(2); ok || ids != nil {
			t.Fatal("max 2 not applied")
		}
		if ids, ok := g.ThinBases(3); !ok || len(ids) != 3 {
			t.Fatalf("ThinBases(3) = %v, %v", ids, ok)
		}
	})
	t.Run("not thin", func(t *testing.T) {
		g := scan(t, buildPack(h, plain(objCommit, old), plain(objCommit, next)))
		if ids, ok := g.ThinBases(256); ids != nil || !ok || g.Thin() {
			t.Fatal("bases for a complete pack")
		}
		if n, err := g.ResolveWith(map[string]Object{id(old): {Type: "commit", Data: old}}); n != 0 || err != nil {
			t.Fatal("resolved without candidates")
		}
		if got := g.AncestryOf(id(old), id(next)); got != FastForward {
			t.Fatalf("ancestry = %s", got)
		}
	})
}

func TestFetchedBases(t *testing.T) {
	for _, f := range formats {
		t.Run(f.name, func(t *testing.T) {
			h := f.hashLen
			id := func(c []byte) string { return objectID(h, c) }
			a := commitObj(h, "a with a long message, long enough for deltas")
			b := commitObj(h, "b with a long message, long enough for deltas")
			c := commitObj(h, "c with a long message, long enough for deltas")
			d := commitObj(h, "d with a long message, long enough for deltas")
			tree := []byte("100644 f\x00" + strings.Repeat("\x02", h))
			// In-pack REF_DELTAs: b on a (earlier), c on d (later), and a delta on a base outside the pack.
			pack := buildPack(h, plain(objCommit, a), refDelta(id(a), makeDelta(a, b)), refDelta(id(d), makeDelta(d, c)),
				plain(objCommit, d), plain(objTree, tree), refDelta(strings.Repeat("9", 2*h), makeDelta(a, b)))
			got, err := FetchedBases(pack, h, []string{id(b), id(c), typedID(h, "tree", tree), strings.Repeat("9", 2*h)})
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 2 || !bytes.Equal(got[id(b)].Data, b) || !bytes.Equal(got[id(c)].Data, c) || got[id(b)].Type != "commit" {
				t.Fatalf("got %d objects", len(got))
			}
			bad := bytes.Clone(pack)
			bad[len(bad)-1] ^= 1
			if _, err := FetchedBases(bad, h, []string{id(b)}); !errors.Is(err, ErrPack) {
				t.Errorf("bad checksum: %v", err)
			}
			if _, err := FetchedBases(pack[:10], h, nil); !errors.Is(err, ErrPack) {
				t.Errorf("truncated: %v", err)
			}
			// Bytes between the last object and the checksum.
			extra := buildPack(h, plain(objCommit, a))
			extra = append(bytes.Clone(extra[:len(extra)-h]), 0)
			hh := newHash(h)
			_, _ = hh.Write(extra)
			if _, err := FetchedBases(hh.Sum(extra), h, []string{id(a)}); !errors.Is(err, ErrPack) {
				t.Errorf("trailing data: %v", err)
			}
		})
	}
	t.Run("limits", func(t *testing.T) {
		objs := make([]pobj, maxFetchedObjects+1)
		for i := range objs {
			objs[i] = plain(objBlob, []byte{byte(i)})
		}
		if _, err := FetchedBases(buildPack(20, objs...), 20, nil); !errors.Is(err, ErrPack) {
			t.Errorf("object count: %v", err)
		}
		blob := make([]byte, maxCommitBytes)
		objs = objs[:0]
		for range maxFetchedInflate/len(blob) + 1 {
			objs = append(objs, plain(objBlob, blob))
		}
		if _, err := FetchedBases(buildPack(20, objs...), 20, nil); !errors.Is(err, ErrPack) {
			t.Errorf("inflated size: %v", err)
		}
		big := commitObj(20, strings.Repeat("x", maxCommitBytes))
		if _, err := FetchedBases(buildPack(20, plain(objCommit, big)), 20, []string{objectID(20, big)}); !errors.Is(err, ErrPack) {
			t.Errorf("commit over the size limit: %v", err)
		}
	})
}

// uploadPackFetch fetches wants from the repository at dir with a real git-upload-pack and FetchCommits.
func uploadPackFetch(t *testing.T, dir, format string, wants []string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "-c", "uploadpack.allowFilter=true", "upload-pack", dir)
	cmd.Env = append(cmd.Environ(), "GIT_PROTOCOL=version=2", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "HOME="+dir)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pack, ferr := FetchCommits(ctx, rwPair{out, in, []io.Closer{in, out}}, format, wants, 8<<20)
	_ = in.Close()
	_ = cmd.Wait()
	if ferr != nil {
		t.Fatalf("fetch: %v; upload-pack: %s", ferr, stderr.String())
	}
	return pack
}

// checkAgainstGit compares every commit HallPass rebuilt with git's own reading of the same object in the repository
// at r: git must store the same bytes under the ID HallPass computed, and read the same tree and parents.
func checkAgainstGit(t *testing.T, r *gitRepo, g *CommitGraph, rec recorder, hashLen int) {
	t.Helper()
	for id, data := range rec {
		if got := r.run(nil, "cat-file", "commit", id); got != string(data) {
			t.Errorf("%s: git stores different content", id)
		}
		parents, ok := g.parents[id]
		wantOK := false
		if ps, valid := commitParents(data, hashLen); valid {
			wantOK = true
			if !slices.Equal(ps, parents) {
				t.Errorf("%s: graph parents %v, parser %v", id, parents, ps)
			}
		}
		if ok != wantOK {
			t.Errorf("%s: in graph %v, parser accepts %v", id, ok, wantOK)
		}
		if !ok {
			continue
		}
		lines := strings.Split(r.run(nil, "log", "--no-walk", "--format=%T%n%P", id), "\n")
		if tree := string(data[5 : 5+2*hashLen]); lines[0] != tree {
			t.Errorf("%s: tree %s, git reads %s", id, tree, lines[0])
		}
		if want := strings.Fields(lines[1]); !slices.Equal(parents, want) {
			t.Errorf("%s: parents %v, git reads %v", id, parents, want)
		}
	}
}

// A thin push after a repack with reachability bitmaps (see TestScanPackThinPushAfterBitmapRepack), for both object
// formats: the bases ThinBases lists are fetched from the host with git-upload-pack, the commits are rebuilt and the
// fast-forward is proven. Every rebuilt commit is compared with git.
func TestResolveWithThinPushFromGit(t *testing.T) {
	for _, f := range formats {
		t.Run(f.name, func(t *testing.T) {
			host := newGitRepo(t, "--object-format="+f.name)
			host.run(nil, "config", "receive.denyCurrentBranch", "ignore")
			r := newGitRepo(t, "--object-format="+f.name)
			write := func(name, content string) {
				if err := os.WriteFile(filepath.Join(r.dir, name), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
				r.run(nil, "add", name)
			}
			// The host's commits share a long message with the new ones and are larger, so a repack stores the new
			// commits as deltas against them.
			long := strings.Repeat(" with a long description", 20)
			for i := range 4 {
				write("f", strings.Repeat(fmt.Sprintf("line %d\n", i), i+1))
				r.run(nil, "commit", "-q", "-m", fmt.Sprintf("change %d%s%s", i, long, long))
			}
			r.run(nil, "push", "-q", host.dir, "main")
			r.run(nil, "checkout", "-q", "-b", "other")
			write("g", "other\n")
			r.run(nil, "commit", "-q", "-m", "other work"+long+long)
			r.run(nil, "push", "-q", host.dir, "other")
			r.run(nil, "checkout", "-q", "main")
			write("f", "new work\n")
			r.run(nil, "commit", "-q", "-m", "new work"+long)
			c := strings.TrimSpace(r.run(nil, "rev-parse", "HEAD"))
			r.run(nil, "merge", "-q", "--no-edit", "-m", "merge"+long, "other")
			m := strings.TrimSpace(r.run(nil, "rev-parse", "HEAD"))
			r.run(nil, "fetch", "-q", host.dir, "+refs/heads/*:refs/remotes/host/*")
			r.run(nil, "repack", "-q", "-a", "-d", "-f", "-b")
			old := strings.TrimSpace(host.run(nil, "rev-parse", "main"))

			for name, tip := range map[string]string{"merge": m, "single commit": c} {
				stream := r.pushCapture(host.dir, tip+":refs/heads/main")
				host.run(nil, "update-ref", "refs/heads/main", old)
				br := bufio.NewReader(bytes.NewReader(stream))
				pc, err := ReadPushCommands(br)
				if err != nil {
					t.Fatal(err)
				}
				u := pc.Updates[0]
				rec := recorder{}
				g, _, err := scanPack(br, io.Discard, f.hashLen, rec.add)
				if err != nil {
					t.Fatal(err)
				}
				if got := g.AncestryOf(u.Old, u.New); got != Unknown || !g.Thin() {
					t.Fatalf("%s: before = %s, thin %v", name, got, g.Thin())
				}
				ids, ok := g.ThinBases(256)
				if !ok || len(ids) == 0 {
					t.Fatalf("%s: ThinBases = %v, %v", name, ids, ok)
				}
				bases, err := FetchedBases(uploadPackFetch(t, host.dir, f.name, ids), f.hashLen, ids)
				if err != nil {
					t.Fatal(err)
				}
				if n, err := g.ResolveWith(bases); err != nil || n == 0 {
					t.Fatalf("%s: ResolveWith = %d, %v", name, n, err)
				}
				if got := g.AncestryOf(u.Old, u.New); got != FastForward {
					t.Fatalf("%s: after = %s", name, got)
				}
				checkAgainstGit(t, r, g, rec, f.hashLen)
			}
		})
	}
}

// Commits with unusual headers (commitHeaderCases) sent as deltas against a host commit: the rebuilt commit's ID is
// the one git computes, and HallPass reads its parents as git does or leaves it out of the graph.
func TestResolveWithHeadersMatchGit(t *testing.T) {
	for _, f := range []struct {
		name    string
		hashLen int
		other   int
	}{{"sha1", 20, 64}, {"sha256", 32, 40}} {
		t.Run(f.name, func(t *testing.T) {
			r := newGitRepo(t, "--object-format="+f.name)
			a := r.commit("a")
			b := r.commit("b")
			aData := []byte(r.run(nil, "cat-file", "commit", a))
			fx := headerFixture{t: strings.TrimSpace(r.run(nil, "rev-parse", a+"^{tree}")), a: a, b: b, z: strings.Repeat("c", f.other)}
			for _, c := range commitHeaderCases(fx) {
				body := []byte(c.body)
				rec := recorder{}
				g, _, err := scanPack(bufio.NewReader(bytes.NewReader(buildPack(f.hashLen, refDelta(a, makeDelta(aData, body))))),
					io.Discard, f.hashLen, rec.add)
				if err != nil {
					t.Fatal(err)
				}
				if n, err := g.ResolveWith(map[string]Object{a: {Type: "commit", Data: aData}}); n != 1 || err != nil {
					t.Fatalf("%s: ResolveWith = %d, %v", c.name, n, err)
				}
				id := objectID(f.hashLen, body)
				if _, ok := rec[id]; !ok {
					t.Fatalf("%s: not rebuilt", c.name)
				}
				if c.body == "" {
					continue
				}
				if gid := r.rawCommit(c.body); gid != id {
					t.Errorf("%s: ID %s, git computes %s", c.name, id, gid)
				}
				if _, ok := g.parents[id]; ok != c.ok {
					t.Errorf("%s: in graph %v, want %v", c.name, ok, c.ok)
				}
				if c.ok {
					checkAgainstGit(t, r, g, rec, f.hashLen)
				}
			}
		})
	}
}

// refApplyDelta is a straightforward reading of git's patch-delta.c, used to check applyDelta.
func refApplyDelta(base, delta []byte) ([]byte, bool) {
	pos := 0
	size := func() (uint64, bool) {
		var v uint64
		for shift := 0; shift < 64; shift += 7 {
			if pos >= len(delta) {
				return 0, false
			}
			c := delta[pos]
			pos++
			v |= uint64(c&0x7f) << shift
			if c&0x80 == 0 {
				return v, true
			}
		}
		return 0, false
	}
	src, ok1 := size()
	dst, ok2 := size()
	if !ok1 || !ok2 || src != uint64(len(base)) || dst > maxCommitBytes {
		return nil, false
	}
	var out []byte
	for pos < len(delta) {
		cmd := delta[pos]
		pos++
		switch {
		case cmd&0x80 != 0:
			var off, n uint64
			for i, bit := range []byte{0x01, 0x02, 0x04, 0x08} {
				if cmd&bit != 0 {
					if pos >= len(delta) {
						return nil, false
					}
					off |= uint64(delta[pos]) << (8 * i)
					pos++
				}
			}
			for i, bit := range []byte{0x10, 0x20, 0x40} {
				if cmd&bit != 0 {
					if pos >= len(delta) {
						return nil, false
					}
					n |= uint64(delta[pos]) << (8 * i)
					pos++
				}
			}
			if n == 0 {
				n = 0x10000
			}
			if off+n > uint64(len(base)) || uint64(len(out))+n > dst {
				return nil, false
			}
			out = append(out, base[off:off+n]...)
		case cmd != 0:
			if pos+int(cmd) > len(delta) || uint64(len(out))+uint64(cmd) > dst {
				return nil, false
			}
			out = append(out, delta[pos:pos+int(cmd)]...)
			pos += int(cmd)
		default:
			return nil, false
		}
	}
	if uint64(len(out)) != dst {
		return nil, false
	}
	if out == nil {
		out = []byte{}
	}
	return out, true
}

func FuzzApplyDelta(f *testing.F) {
	base := []byte("tree 0123\nparent aaaa\n\nmessage one\n")
	f.Add(base, []byte("tree 0123\nparent bbbb\n\nmessage two\n"), makeDelta(base, []byte("tree 0123\n\nmsg\n")))
	f.Add(base, []byte{}, []byte{byte(len(base)), 0})
	f.Add([]byte{}, []byte("x"), []byte{0, 1, 0x91, 0, 1})
	f.Add(base, base, []byte{byte(len(base)), 4, 0x80, 0})
	f.Fuzz(func(t *testing.T, base, target, delta []byte) {
		got, err := applyDelta(base, delta)
		want, ok := refApplyDelta(base, delta)
		if (err == nil) != ok || (ok && !bytes.Equal(got, want)) {
			t.Fatalf("applyDelta = %q, %v; reference = %q, %v", got, err, want, ok)
		}
		if err == nil && len(got) > maxCommitBytes {
			t.Fatalf("result of %d bytes", len(got))
		}
		if len(target) <= maxCommitBytes {
			if got, err := applyDelta(base, makeDelta(base, target)); err != nil || !bytes.Equal(got, target) {
				t.Fatalf("round trip: %q, %v", got, err)
			}
		}
	})
}

// FuzzResolveWith scans an arbitrary pack, offers arbitrary objects as fetched bases (under their own ID, under the IDs
// ThinBases asks for, and with the wrong type) and checks that the graph only holds commits whose IDs are computed
// from their content with the parents git reads, that a fast-forward is only proven for such a commit, and that the
// caps hold. Where git is available, every rebuilt commit's parents are compared with git's.
func FuzzResolveWith(f *testing.F) {
	for _, h := range []int{20, 32} {
		id := func(c []byte) string { return objectID(h, c) }
		long := strings.Repeat(" long text", 10)
		old := commitObj(h, "old"+long)
		next := commitObj(h, "next"+long, id(old))
		next2 := commitObj(h, "next2"+long, id(next))
		late := []byte("tree " + strings.Repeat("4", 2*h) + "\n" + who + "\nparent " + id(old) + "\n\nlate" + long + "\n")
		sha256 := h == 32
		f.Add(sha256, buildPack(h, refDelta(id(old), makeDelta(old, next))), old, next)
		f.Add(sha256, buildPack(h, refDelta(id(old), makeDelta(old, next)), ofsDelta(0, makeDelta(next, next2))), old, []byte{})
		f.Add(sha256, buildPack(h, refDelta(id(next), makeDelta(next, next2)), refDelta(id(old), makeDelta(old, next))), old, next2)
		f.Add(sha256, buildPack(h, refDelta(id(next), makeDelta(next, next2)), plain(objCommit, next)), old, next)
		f.Add(sha256, buildPack(h, refDelta(id(old), makeDelta(old, late))), old, late)
	}
	var repos [2]*gitRepo
	if _, err := exec.LookPath("git"); err == nil {
		repos[0], repos[1] = newGitRepo(f), newGitRepo(f, "--object-format=sha256")
	}
	f.Fuzz(func(t *testing.T, sha256 bool, pack, base1, base2 []byte) {
		h, repo := 20, repos[0]
		if sha256 {
			h, repo = 32, repos[1]
		}
		rec := recorder{}
		g, _, err := scanPack(bufio.NewReader(bytes.NewReader(pack)), io.Discard, h, rec.add)
		if err != nil {
			return
		}
		ids, ok := g.ThinBases(256)
		if !ok && ids != nil || len(ids) > 256 || !slices.IsSorted(ids) {
			t.Fatalf("ThinBases = %v, %v", ids, ok)
		}
		bases := map[string]Object{objectID(h, base1): {Type: "commit", Data: base1}, typedID(h, "tree", base2): {Type: "tree", Data: base2}}
		for _, id := range ids {
			if _, ok := g.parents[id]; ok {
				t.Fatalf("thin base %s is a pack commit", id)
			}
			if _, ok := bases[id]; !ok {
				bases[id] = Object{Type: "commit", Data: base2} // normally a hash mismatch
			}
		}
		_, _ = g.ResolveWith(bases)
		for id, ps := range g.parents {
			data, ok := rec[id]
			if !ok || objectID(h, data) != id {
				t.Fatalf("graph node %s was not computed from content", id)
			}
			if want, ok := commitParents(data, h); !ok || !slices.Equal(want, ps) {
				t.Fatalf("node %s: parents %v, parser %v %v", id, ps, want, ok)
			}
		}
		candidates := slices.Collect(func(yield func(string) bool) {
			for id := range bases {
				_ = yield(id)
			}
			for id := range rec {
				_ = yield(id)
			}
		})
		for _, o := range candidates {
			for _, n := range candidates {
				if o != n && g.AncestryOf(o, n) == FastForward {
					if _, ok := rec[n]; !ok {
						t.Fatalf("fast-forward to %s, which is not a rebuilt commit", n)
					}
				}
			}
		}
		if res := g.res; res != nil && (res.cands > maxCandidates || res.candData > maxCandidateData || res.total > maxTotalCommitData) {
			t.Fatalf("caps: %d candidates, %d bytes, %d total", res.cands, res.candData, res.total)
		}
		if repo == nil {
			return
		}
		for id, data := range rec {
			if _, ok := g.parents[id]; !ok {
				continue
			}
			rt := &gitRepo{t: t, dir: repo.dir}
			if gid := rt.rawCommit(string(data)); gid != id {
				t.Fatalf("ID %s, git computes %s", id, gid)
			}
			out, err := rt.try(nil, "log", "--no-walk", "--format=%P", id)
			if err != nil {
				t.Fatalf("accepted %q, but git cannot read it: %v", data, err)
			}
			if want := strings.Fields(out); !slices.Equal(g.parents[id], want) {
				t.Fatalf("%q: parents %v, git reads %v", data, g.parents[id], want)
			}
		}
	})
}

// bigCommit is a valid commit of about maxCommitBytes.
func bigCommit(h int) []byte {
	c := commitObj(h, "big")
	return append(c[:len(c)-1], bytes.Repeat([]byte("x"), maxCommitBytes-len(c))...)
}

// overDeclared is a delta on base that declares a maxCommitBytes result but produces only 64 KiB of it.
func overDeclared(base []byte) []byte {
	d := appendDeltaSize(appendDeltaSize(nil, len(base)), maxCommitBytes)
	return appendCopy(d, 0, 0xffff)
}

// copyAll is a delta that rebuilds base unchanged: a few bytes that make the scanner allocate len(base).
func copyAll(base []byte) []byte {
	d := appendDeltaSize(appendDeltaSize(nil, len(base)), len(base))
	for off := 0; off < len(base); off += 0xffff {
		d = appendCopy(d, off, min(len(base)-off, 0xffff))
	}
	return d
}

func allocated(f func()) uint64 {
	var a, b runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&a)
	f()
	runtime.ReadMemStats(&b)
	return b.TotalAlloc - a.TotalAlloc
}

// TestDeltaBudget: many candidates on one large base must not allocate more than the commit-data budget (a delta's
// declared result is charged before it is applied), in the fetched-base path and in the scan path.
func TestDeltaBudget(t *testing.T) {
	const h = 20
	const n = 512
	const slack = 64 << 20
	base := bigCommit(h)
	baseID := objectID(h, base)
	delta := copyAll(base)

	t.Run("ResolveWith", func(t *testing.T) {
		objs := make([]pobj, n)
		for i := range objs {
			objs[i] = refDelta(baseID, delta)
		}
		pack := buildPack(h, objs...)
		g := scan(t, pack)
		var resolved int
		var err error
		alloc := allocated(func() {
			resolved, err = g.ResolveWith(map[string]Object{baseID: {Type: "commit", Data: base}})
		})
		if err != nil {
			t.Fatal(err)
		}
		// Each candidate's delta is charged once while it waits, and each applied result is charged its declared size
		// once more; what is left of the budget holds exactly this many results. Charging a result twice halves it.
		want := (maxTotalCommitData - n*len(delta)) / len(base)
		if resolved != want {
			t.Errorf("resolved %d commits, want exactly %d", resolved, want)
		}
		if alloc > maxTotalCommitData+slack {
			t.Errorf("allocated %d MiB for %d candidates", alloc>>20, n)
		}
		if g.complete {
			t.Error("graph complete although candidates were left unresolved")
		}
	})
	t.Run("ResolveWith within budget", func(t *testing.T) {
		// One candidate below the budget edge: its delta and its result all fit, so every candidate must resolve.
		fit := maxTotalCommitData/len(base) - 1
		objs := make([]pobj, fit)
		for i := range objs {
			objs[i] = refDelta(baseID, delta)
		}
		g := scan(t, buildPack(h, objs...))
		resolved, err := g.ResolveWith(map[string]Object{baseID: {Type: "commit", Data: base}})
		if err != nil {
			t.Fatal(err)
		}
		if resolved != fit {
			t.Errorf("resolved %d of %d candidates that fit the budget", resolved, fit)
		}
	})
	t.Run("ResolveWith failing deltas", func(t *testing.T) {
		// Each delta declares a 1 MiB result, applies to the right base, and then fails (its result is shorter than it
		// declares). Its declared size is charged before it is applied, so the failures stop at the budget.
		bad := overDeclared(base)
		objs := make([]pobj, n)
		for i := range objs {
			objs[i] = refDelta(baseID, bad)
		}
		g := scan(t, buildPack(h, objs...))
		var err error
		alloc := allocated(func() {
			_, err = g.ResolveWith(map[string]Object{baseID: {Type: "commit", Data: base}})
		})
		if err == nil {
			t.Error("failing deltas were not reported")
		}
		if alloc > maxTotalCommitData+slack {
			t.Errorf("allocated %d MiB for %d failing deltas", alloc>>20, n)
		}
		if g.complete {
			t.Error("graph complete although the deltas failed")
		}
	})
	t.Run("ScanPack known base", func(t *testing.T) {
		objs := []pobj{plain(objCommit, base)}
		for range n {
			objs = append(objs, refDelta(baseID, delta))
		}
		pack := buildPack(h, objs...)
		var g *CommitGraph
		alloc := allocated(func() { g = scan(t, pack) })
		if alloc > 2*maxTotalCommitData+slack {
			t.Errorf("allocated %d MiB for %d deltas", alloc>>20, n)
		}
		if g.res != nil && g.res.total > maxTotalCommitData {
			t.Errorf("commit data %d beyond the budget", g.res.total)
		}
		if g.complete {
			t.Error("graph complete although the budget was exhausted")
		}
	})
	t.Run("ScanPack waiting on later base", func(t *testing.T) {
		objs := make([]pobj, 0, n+1)
		for range n {
			objs = append(objs, refDelta(baseID, delta))
		}
		objs = append(objs, plain(objCommit, base))
		pack := buildPack(h, objs...)
		var g *CommitGraph
		alloc := allocated(func() { g = scan(t, pack) })
		if alloc > 2*maxTotalCommitData+slack {
			t.Errorf("allocated %d MiB for %d candidates", alloc>>20, n)
		}
		if g.complete {
			t.Error("graph complete although the budget was exhausted")
		}
	})
}
