package gitproto

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/zlib"
	"crypto/sha1" //nolint:gosec // git object IDs: identification, not a security boundary (SHA-1 repositories)
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"slices"
	"strconv"
)

// Limits for pack inspection. A pack beyond them is forwarded as usual but its ancestry is unknown, so a force-push
// check fails closed.
const (
	maxPackObjects     = 2_000_000
	maxObjectSize      = 4 << 30 // larger objects (huge blobs) make the push refused rather than inspected
	maxCommitBytes     = 1 << 20
	maxTotalCommitData = 64 << 20
	// Candidate deltas (REF_DELTAs of commit size whose base is missing, ADR-0064) are kept for ResolveWith within
	// these caps, inside maxTotalCommitData.
	maxCandidates    = 4096
	maxCandidateData = 16 << 20
	// A pack fetched from the host (FetchedBases) is read within these limits: the objects' declared sizes in total,
	// and the object count. With "deepen 1" and "filter tree:0" the host sends one object per wanted ID.
	maxFetchedInflate = 64 << 20
	maxFetchedObjects = 4096
)

// Pack object types.
const (
	objCommit   = 1
	objTree     = 2
	objBlob     = 3
	objTag      = 4
	objOfsDelta = 6
	objRefDelta = 7
)

// ErrPack is returned for a pack that cannot be parsed.
var ErrPack = errors.New("malformed pack")

// CommitGraph holds the parents of the commits a push sends, keyed by object ID.
type CommitGraph struct {
	parents map[string][]string
	// complete is false when some objects could not be resolved (a delta whose base is not in the pack, or limits),
	// so a commit may be missing.
	complete bool
	// thin is true when some object was sent as a delta whose base is not a commit in the pack (normally an object
	// only the host has): a thin pack.
	thin bool
	// res holds the retained candidate deltas still waiting for a base, for ResolveWith. It is nil when nothing waits.
	res *resolver
}

// Object is an object fetched from the git host, offered to ResolveWith as a delta base. Type is the git object type
// ("commit", "tree", "blob" or "tag"); Data is the object's content without the "&lt;type&gt; &lt;size&gt;\x00" header.
type Object struct {
	Type string
	Data []byte
}

// candidate is a retained delta whose base was not available when it was read: a REF_DELTA whose base is not (yet) a
// commit of the pack, or an OFS_DELTA whose base is such a candidate. off is its offset in the pack, so OFS_DELTAs
// can chain on it once it is resolved.
type candidate struct {
	off   int64
	delta []byte
}

// resolver rebuilds commits from deltas. Keys of waiting are "r&lt;hex id&gt;" for a REF_DELTA waiting for the object
// with that ID and "o&lt;offset&gt;" for an OFS_DELTA waiting for the candidate at that pack offset.
type resolver struct {
	hashLen  int
	byOffset map[int64][]byte  // resolved commits by pack offset, for offset deltas
	byID     map[string][]byte // resolved commits by object ID, for ref deltas
	waiting  map[string][]candidate
	candOff  map[int64]bool // offsets of retained candidates
	pending  int            // retained candidates not resolved yet
	cands    int            // candidates ever retained (at most maxCandidates)
	candData int            // their delta bytes (at most maxCandidateData)
	total    int            // commit and candidate bytes kept (at most maxTotalCommitData)
	// onCommit, when set (tests), sees every commit added to the graph with its content.
	onCommit func(id string, data []byte)
}

// Thin reports whether the pack holds deltas whose base is not a commit in the pack (normally an object only the
// host has). git sends such packs by default ("git push --thin"), and after a repack with reachability bitmaps it can
// reuse a stored delta of a new commit against a commit on the host: that commit cannot be read from the pack, so its
// ancestry is Unknown. "git push --no-thin" sends every pushed commit readable.
func (g *CommitGraph) Thin() bool { return g.thin }

// Has reports whether the commit id was read or rebuilt from the pack. git leaves out commits the host already has, so
// a pushed tip missing from a pack that is not thin is normally a commit the host has (in any of its refs). Has only
// tells why AncestryOf is Unknown; it never proves anything.
func (g *CommitGraph) Has(id string) bool {
	_, ok := g.parents[id]
	return ok
}

// Fast-forward results.
const (
	FastForward    = "fast-forward"
	NotFastForward = "not-fast-forward"
	Unknown        = "unknown"
)

// AncestryOf reports whether old is an ancestor of new using only the pushed commits. It is FastForward when a parent
// chain inside the pack leads from new to old; NotFastForward when the pack holds the complete history of new and old
// is not in it; Unknown otherwise (the history continues on the host, or new was not pushed). Only FastForward proves
// that an update is not a force-push.
func (g *CommitGraph) AncestryOf(old, new string) string {
	if old == new {
		return FastForward
	}
	if _, ok := g.parents[new]; !ok {
		return Unknown // new already exists on the host, or was not resolvable: cannot prove anything
	}
	seen := map[string]bool{new: true}
	queue := []string{new}
	leftPack := false
	for len(queue) > 0 {
		c := queue[0]
		queue = queue[1:]
		ps, inPack := g.parents[c]
		if !inPack {
			leftPack = true // the history continues on the host, where old may still be an ancestor
			continue
		}
		for _, p := range ps {
			if p == old {
				return FastForward
			}
			if !seen[p] {
				seen[p] = true
				queue = append(queue, p)
			}
		}
	}
	if leftPack || !g.complete {
		return Unknown
	}
	return NotFastForward // the whole history of new is in the pack (a new root) and old is not in it
}

// byteTee reads from a bufio.Reader, copies every byte it returns to w, and counts them. It implements io.ByteReader so
// the zlib decompressor reads exactly the compressed bytes of each object and no further.
type byteTee struct {
	r   *bufio.Reader
	w   *bufio.Writer
	off int64
	err error
}

func (t *byteTee) ReadByte() (byte, error) {
	b, err := t.r.ReadByte()
	if err != nil {
		return 0, err
	}
	t.off++
	if t.err == nil {
		t.err = t.w.WriteByte(b)
	}
	return b, nil
}

func (t *byteTee) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	t.off += int64(n)
	if n > 0 && t.err == nil {
		_, t.err = t.w.Write(p[:n])
	}
	return n, err
}

// ScanPack reads a pack from r and forwards every byte to w except the trailing checksum, which it returns: the caller
// writes it only once it has decided to let the push through. Without the checksum the host refuses the pack and
// applies no ref update. hashLen is 20 (SHA-1) or 32 (SHA-256).
//
// A REF_DELTA whose base is not a commit of the pack is kept as a candidate when its delta header says source and
// result are commit-sized (within maxCandidates and maxCandidateData): ThinBases lists the bases they wait for, and
// ResolveWith rebuilds them once those bases were fetched from the host. A REF_DELTA whose base comes later in the
// pack is resolved when the base is read.
func ScanPack(r *bufio.Reader, w io.Writer, hashLen int) (*CommitGraph, []byte, error) {
	return scanPack(r, w, hashLen, nil)
}

func scanPack(r *bufio.Reader, w io.Writer, hashLen int, onCommit func(string, []byte)) (*CommitGraph, []byte, error) {
	bw := bufio.NewWriterSize(w, 64<<10)
	t := &byteTee{r: r, w: bw}
	g, err := scanObjects(t, hashLen, scanLimits{maxObjects: maxPackObjects}, onCommit)
	if ferr := bw.Flush(); err == nil {
		err = ferr
	}
	if err == nil {
		err = t.err
	}
	if err != nil {
		return nil, nil, err
	}
	trailer := make([]byte, hashLen)
	if _, err := io.ReadFull(r, trailer); err != nil {
		return nil, nil, fmt.Errorf("%w: missing checksum", ErrPack)
	}
	g.endScan()
	return g, trailer, nil
}

func newHash(hashLen int) hash.Hash {
	if hashLen == 32 {
		return sha256.New()
	}
	return sha1.New() //nolint:gosec // see import
}

// scanLimits bound a scan. maxObjects is the object count beyond which the graph is incomplete (pushed packs) or the
// pack is refused (strict, fetched packs); maxInflate, when positive, bounds the declared sizes of all objects.
type scanLimits struct {
	maxObjects uint32
	maxInflate uint64
	strict     bool
}

func scanObjects(t *byteTee, hashLen int, lim scanLimits, onCommit func(string, []byte)) (*CommitGraph, error) {
	var hdr [12]byte
	if _, err := io.ReadFull(t, hdr[:]); err != nil {
		return nil, fmt.Errorf("%w: header", ErrPack)
	}
	if string(hdr[:4]) != "PACK" {
		return nil, fmt.Errorf("%w: signature", ErrPack)
	}
	if v := binary.BigEndian.Uint32(hdr[4:8]); v != 2 && v != 3 {
		return nil, fmt.Errorf("%w: version %d", ErrPack, v)
	}
	count := binary.BigEndian.Uint32(hdr[8:12])
	if lim.strict && count > lim.maxObjects {
		return nil, fmt.Errorf("%w: too many objects", ErrPack)
	}
	g := &CommitGraph{parents: map[string][]string{}, complete: count <= lim.maxObjects, res: &resolver{
		hashLen: hashLen, byOffset: map[int64][]byte{}, byID: map[string][]byte{}, waiting: map[string][]candidate{},
		candOff: map[int64]bool{}, onCommit: onCommit,
	}}
	res := g.res
	var inflated uint64
	for i := uint32(0); i < count; i++ {
		start := t.off
		typ, size, err := readObjectHeader(t)
		if err != nil {
			return nil, err
		}
		if lim.maxInflate > 0 {
			if inflated += size; size > lim.maxInflate || inflated > lim.maxInflate {
				return nil, fmt.Errorf("%w: objects too large", ErrPack)
			}
		}
		var base []byte
		baseKnown := false
		waitKey := "" // for a delta whose base is not known yet but may become known: what it waits for
		switch typ {
		case objOfsDelta:
			rel, err := readOfsDelta(t)
			if err != nil {
				return nil, err
			}
			if b, ok := res.byOffset[start-rel]; ok {
				base, baseKnown = b, true
			} else if res.candOff[start-rel] {
				waitKey = "o" + strconv.FormatInt(start-rel, 10)
			}
		case objRefDelta:
			id := make([]byte, hashLen)
			if _, err := io.ReadFull(t, id); err != nil {
				return nil, fmt.Errorf("%w: delta base", ErrPack)
			}
			hexID := hex.EncodeToString(id)
			base, baseKnown = res.byID[hexID]
			if !baseKnown {
				waitKey = "r" + hexID
			}
		case objCommit, objTree, objBlob, objTag:
		default:
			return nil, fmt.Errorf("%w: object type %d", ErrPack, typ)
		}
		if waitKey != "" {
			if err := res.retain(g, t, start, size, waitKey); err != nil {
				return nil, err
			}
			continue
		}
		keep := typ == objCommit || baseKnown
		data, err := inflate(t, size, keep)
		if err != nil {
			return nil, err
		}
		if typ == objOfsDelta || typ == objRefDelta {
			if !baseKnown {
				continue // an offset delta whose base is not a commit of the pack
			}
			if data == nil {
				data = []byte{} // a delta job needs a non-nil delta; an empty one is malformed
			}
			if _, err := g.run([]job{{off: start, base: base, delta: data}}); err != nil {
				return nil, err
			}
			continue
		}
		if typ != objCommit {
			continue
		}
		if _, err := g.addCommit(start, data); err != nil {
			return nil, err
		}
	}
	return g, nil
}

// retain reads a delta whose base is not available (yet) and keeps it as a candidate when it is commit-sized and the
// caps allow; otherwise it is dropped and the commit it may hold is missing from the graph (a dropped REF_DELTA makes
// the pack thin).
func (res *resolver) retain(g *CommitGraph, t *byteTee, start int64, size uint64, key string) error {
	drop := func() {
		g.complete = false
		if key[0] == 'r' {
			g.thin = true
		}
	}
	if size > maxCommitBytes {
		_, err := inflate(t, size, false)
		drop()
		return err
	}
	delta, err := inflate(t, size, true)
	if err != nil {
		return err
	}
	src, dst, ok := deltaHeader(delta)
	if !ok || src > maxCommitBytes || dst > maxCommitBytes || res.cands >= maxCandidates ||
		res.candData+len(delta) > maxCandidateData || res.total+len(delta) > maxTotalCommitData {
		drop() // not a commit, or beyond the caps: never resolved
		return nil
	}
	res.cands++
	res.pending++
	res.candData += len(delta)
	res.total += len(delta)
	res.candOff[start] = true
	res.waiting[key] = append(res.waiting[key], candidate{off: start, delta: delta})
	return nil
}

// addCommit adds a commit read or rebuilt from the pack at offset off: its ID is computed from data, its parents are
// read as git reads them, and the candidates waiting for it are resolved in turn. It returns the number of commits
// added (this one and those rebuilt from it; a commit beyond maxTotalCommitData is not added), and an error wrapping
// ErrPack when a waiting delta does not apply to its base: the pack is malformed and the host refuses it too. The other
// deltas are still resolved.
func (g *CommitGraph) addCommit(off int64, data []byte) (int, error) {
	return g.run([]job{{off: off, data: data}})
}

// job is a unit of work for run: a commit to add, or a delta (already counted in the budget) to apply to base first.
type job struct {
	off   int64
	data  []byte // a commit to add, when delta is nil
	base  []byte
	delta []byte
}

// applyBudgeted applies delta to base unless the result, as the delta declares it, no longer fits the commit-data
// budget; ok is false then and the graph is incomplete. The check comes before any allocation, and the declared size is
// charged to the budget before the delta is applied, whether or not it applies: a delta that fails still spends its
// budget, so the memory and CPU spent on deltas stay within maxTotalCommitData however many candidates wait for one
// base. On success the result has exactly the declared size, so the caller must not charge it again.
func (g *CommitGraph) applyBudgeted(base, delta []byte) (out []byte, ok bool, err error) {
	_, dst, valid := deltaHeader(delta)
	if !valid || dst > maxCommitBytes {
		return nil, false, fmt.Errorf("%w: delta size", ErrPack)
	}
	if g.res.total+int(dst) > maxTotalCommitData { // dst <= maxCommitBytes
		g.complete = false
		return nil, false, nil
	}
	g.res.total += int(dst)
	out, err = applyDeltaCap(base, delta, dst)
	if err != nil {
		return nil, false, err
	}
	return out, true, nil
}

// run adds the commits of jobs and, in turn, those rebuilt from them. Waiting candidates are queued, not their results:
// a delta is applied only when its turn comes and its declared result still fits the budget.
func (g *CommitGraph) run(queue []job) (int, error) {
	res := g.res
	added := 0
	var firstErr error
	for len(queue) > 0 {
		j := queue[0]
		queue[0] = job{}
		queue = queue[1:]
		if j.delta != nil {
			out, ok, err := g.applyBudgeted(j.base, j.delta) // charges the declared size
			if err != nil {
				firstErr = cmp.Or(firstErr, err)
			}
			if !ok {
				continue
			}
			j.data = out
		} else {
			if res.total+len(j.data) > maxTotalCommitData {
				g.complete = false
				continue
			}
			res.total += len(j.data)
		}
		added++
		id := objectID(res.hashLen, j.data)
		res.byOffset[j.off] = j.data
		res.byID[id] = j.data
		if res.onCommit != nil {
			res.onCommit(id, j.data)
		}
		if ps, ok := commitParents(j.data, res.hashLen); ok {
			g.parents[id] = ps
		} else {
			// git would read this commit's parents differently, or not at all: leave it out of the graph, so any
			// proof through it is Unknown and the update is refused.
			g.complete = false
		}
		for _, key := range []string{"o" + strconv.FormatInt(j.off, 10), "r" + id} {
			for _, c := range res.waiting[key] {
				res.pending--
				queue = append(queue, job{off: c.off, base: j.data, delta: c.delta})
			}
			delete(res.waiting, key)
		}
	}
	return added, firstErr
}

// endScan records what the scan could not resolve. A REF_DELTA still waiting for its base makes the pack thin and the
// graph incomplete. The commits read so far are not needed any more: candidates still waiting can only resolve
// against fetched bases or against each other.
func (g *CommitGraph) endScan() {
	res := g.res
	for key := range res.waiting {
		if key[0] == 'r' {
			g.thin = true
		}
	}
	if res.pending > 0 {
		g.complete = false
	}
	if res.pending == 0 {
		g.res = nil
		return
	}
	res.byOffset, res.byID = map[int64][]byte{}, map[string][]byte{}
}

// ThinBases returns the IDs (lower-case hex, sorted) of the objects that retained candidate deltas wait for: objects
// that are neither in the pack nor rebuilt from it, normally commits only the host has. ok is false, and ids nil, when
// there are more than max of them (at most 256): then none should be fetched. Tree and blob bases are listed too,
// since a delta does not name its type; ResolveWith only uses commits. A candidate based on another candidate that
// itself waits for a fetched base is listed with an ID the host does not have.
func (g *CommitGraph) ThinBases(max int) (ids []string, ok bool) {
	if max <= 0 || max > maxWants {
		max = maxWants
	}
	if g.res == nil {
		return nil, true
	}
	for key := range g.res.waiting {
		if key[0] == 'r' {
			ids = append(ids, key[1:])
		}
	}
	if len(ids) > max {
		return nil, false
	}
	slices.Sort(ids)
	return ids, true
}

// ResolveWith rebuilds retained candidate deltas with bases fetched from the git host and adds the commits to the
// graph. bases maps an object ID (lower-case hex) to the object; each one is used only if it is one of the IDs
// ThinBases lists, its type is commit, it is at most maxCommitBytes and its content hashes to its ID (SHA-1 or
// SHA-256, as the pack). Anything else is ignored: a host can make the proof fail, never make it succeed wrongly.
//
// Resolution runs to a fixed point: deltas on a fetched base, then deltas whose base is a commit rebuilt from them
// (REF_DELTA by ID or OFS_DELTA by offset). The rebuilt commits get IDs computed from their content and parents read
// with the git-equivalent parser; fetched bases themselves never become graph nodes, so AncestryOf still proves a
// parent chain of pushed commits. It returns the number of commits rebuilt, and an error (wrapping ErrPack) when a
// delta does not apply to its verified base: the host would refuse such a pack too. Not safe for concurrent use.
func (g *CommitGraph) ResolveWith(bases map[string]Object) (int, error) {
	if g.res == nil {
		return 0, nil
	}
	res := g.res
	ids := make([]string, 0, len(bases))
	for id := range bases {
		ids = append(ids, id)
	}
	slices.Sort(ids) // deterministic order, so the same input gives the same graph and budget use
	resolved := 0
	var firstErr error
	for _, id := range ids {
		obj := bases[id]
		waiting, ok := res.waiting["r"+id]
		if !ok || obj.Type != "commit" || len(obj.Data) > maxCommitBytes || len(id) != 2*res.hashLen ||
			objectID(res.hashLen, obj.Data) != id {
			continue
		}
		delete(res.waiting, "r"+id)
		for _, c := range waiting {
			res.pending--
			n, err := g.run([]job{{off: c.off, base: obj.Data, delta: c.delta}})
			resolved += n
			if err != nil {
				firstErr = cmp.Or(firstErr, err)
			}
		}
	}
	return resolved, firstErr
}

// FetchedBases reads a pack fetched from the git host (gitproto.FetchCommits) and returns the commits among wants,
// keyed by their ID computed from content. The pack must be self-contained: its deltas are resolved against objects
// of the same pack only, in any order. Its checksum is verified, objects are bounded (maxCommitBytes for kept data,
// maxFetchedInflate for all declared sizes, maxFetchedObjects), and anything that is not a wanted commit is dropped.
// ResolveWith verifies the returned objects again.
func FetchedBases(pack []byte, hashLen int, wants []string) (map[string]Object, error) {
	if len(pack) < 12+hashLen {
		return nil, fmt.Errorf("%w: truncated", ErrPack)
	}
	body := pack[:len(pack)-hashLen]
	h := newHash(hashLen)
	_, _ = h.Write(body)
	if !bytes.Equal(h.Sum(nil), pack[len(body):]) {
		return nil, fmt.Errorf("%w: checksum", ErrPack)
	}
	t := &byteTee{r: bufio.NewReader(bytes.NewReader(body)), w: bufio.NewWriter(io.Discard)}
	g, err := scanObjects(t, hashLen, scanLimits{maxObjects: maxFetchedObjects, maxInflate: maxFetchedInflate, strict: true}, nil)
	if err != nil {
		return nil, err
	}
	if t.off != int64(len(body)) {
		return nil, fmt.Errorf("%w: trailing data", ErrPack)
	}
	out := map[string]Object{}
	for _, id := range wants {
		if data, ok := g.res.byID[id]; ok {
			out[id] = Object{Type: "commit", Data: data}
		}
	}
	return out, nil
}

func objectID(hashLen int, commit []byte) string {
	h := newHash(hashLen)
	_, _ = io.WriteString(h, "commit "+strconv.Itoa(len(commit))+"\x00")
	_, _ = h.Write(commit)
	return hex.EncodeToString(h.Sum(nil))
}

func readObjectHeader(r io.ByteReader) (typ int, size uint64, err error) {
	c, err := r.ReadByte()
	if err != nil {
		return 0, 0, fmt.Errorf("%w: object header", ErrPack)
	}
	typ = int(c>>4) & 7
	size = uint64(c & 0x0f)
	shift := 4
	for c&0x80 != 0 {
		if shift > 57 {
			return 0, 0, fmt.Errorf("%w: object size", ErrPack)
		}
		if c, err = r.ReadByte(); err != nil {
			return 0, 0, fmt.Errorf("%w: object header", ErrPack)
		}
		size |= uint64(c&0x7f) << shift
		shift += 7
	}
	return typ, size, nil
}

func readOfsDelta(r io.ByteReader) (int64, error) {
	c, err := r.ReadByte()
	if err != nil {
		return 0, fmt.Errorf("%w: delta offset", ErrPack)
	}
	off := int64(c & 0x7f)
	for c&0x80 != 0 {
		if off > 1<<48 {
			return 0, fmt.Errorf("%w: delta offset", ErrPack)
		}
		if c, err = r.ReadByte(); err != nil {
			return 0, fmt.Errorf("%w: delta offset", ErrPack)
		}
		off = ((off + 1) << 7) | int64(c&0x7f)
	}
	if off <= 0 {
		return 0, fmt.Errorf("%w: delta offset", ErrPack)
	}
	return off, nil
}

// inflate decompresses one object's zlib stream. When keep is false the data is discarded (trees and blobs); kept
// data is bounded by maxCommitBytes.
func inflate(r io.Reader, size uint64, keep bool) ([]byte, error) {
	if size > maxObjectSize {
		return nil, fmt.Errorf("%w: object too large to inspect", ErrPack)
	}
	zr, err := zlib.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("%w: compressed data", ErrPack)
	}
	defer zr.Close()
	// Decompression is bounded by the declared size (itself bounded): a stream that inflates further is malformed.
	limited := io.LimitReader(zr, int64(size)+1) //nolint:gosec // size <= maxObjectSize
	if !keep {
		n, err := io.Copy(io.Discard, limited)
		if err != nil || n != int64(size) { //nolint:gosec // size <= maxObjectSize
			return nil, fmt.Errorf("%w: object size", ErrPack)
		}
		return nil, endOfStream(zr)
	}
	if size > maxCommitBytes {
		return nil, fmt.Errorf("%w: commit too large", ErrPack)
	}
	data, err := io.ReadAll(limited)
	if err != nil || uint64(len(data)) != size {
		return nil, fmt.Errorf("%w: object size", ErrPack)
	}
	return data, endOfStream(zr)
}

// endOfStream reads the end of a zlib stream (and its checksum) after exactly the declared bytes, so the next object
// starts where it should. Any further data means the object is malformed.
func endOfStream(zr io.Reader) error {
	var b [1]byte
	if n, err := zr.Read(b[:]); n != 0 || (err != nil && !errors.Is(err, io.EOF)) {
		return fmt.Errorf("%w: compressed data", ErrPack)
	}
	return nil
}

// applyDelta applies a git delta to base.
func applyDelta(base, delta []byte) ([]byte, error) { return applyDeltaCap(base, delta, 64<<10) }

// applyDeltaCap is applyDelta with the initial capacity of the result, at most the size the delta declares. A caller that
// has charged the declared size to a budget passes it, so the result is allocated once.
func applyDeltaCap(base, delta []byte, capHint uint64) ([]byte, error) {
	r := bytes.NewReader(delta)
	srcSize, err := deltaSize(r)
	if err != nil || srcSize != uint64(len(base)) {
		return nil, fmt.Errorf("%w: delta base size", ErrPack)
	}
	dstSize, err := deltaSize(r)
	if err != nil || dstSize > maxCommitBytes {
		return nil, fmt.Errorf("%w: delta size", ErrPack)
	}
	// Grow with the output rather than trusting the declared size: a delta of a few bytes may declare 1 MiB.
	out := make([]byte, 0, min(dstSize, capHint))
	for r.Len() > 0 {
		cmd, _ := r.ReadByte()
		if cmd&0x80 != 0 {
			var off, n uint64
			for i := range 4 {
				if cmd&(1<<i) != 0 {
					b, err := r.ReadByte()
					if err != nil {
						return nil, fmt.Errorf("%w: delta copy", ErrPack)
					}
					off |= uint64(b) << (8 * i)
				}
			}
			for i := range 3 {
				if cmd&(0x10<<i) != 0 {
					b, err := r.ReadByte()
					if err != nil {
						return nil, fmt.Errorf("%w: delta copy", ErrPack)
					}
					n |= uint64(b) << (8 * i)
				}
			}
			if n == 0 {
				n = 0x10000
			}
			if off+n > uint64(len(base)) || uint64(len(out))+n > dstSize {
				return nil, fmt.Errorf("%w: delta copy out of range", ErrPack)
			}
			out = append(out, base[off:off+n]...)
		} else if cmd != 0 {
			n := int(cmd)
			if r.Len() < n || uint64(len(out))+uint64(cmd) > dstSize {
				return nil, fmt.Errorf("%w: delta insert", ErrPack)
			}
			chunk := make([]byte, n)
			_, _ = r.Read(chunk)
			out = append(out, chunk...)
		} else {
			return nil, fmt.Errorf("%w: delta opcode 0", ErrPack)
		}
	}
	if uint64(len(out)) != dstSize {
		return nil, fmt.Errorf("%w: delta result size", ErrPack)
	}
	return out, nil
}

// deltaHeader reads the source and result sizes a delta declares.
func deltaHeader(delta []byte) (src, dst uint64, ok bool) {
	r := bytes.NewReader(delta)
	src, err := deltaSize(r)
	if err != nil {
		return 0, 0, false
	}
	dst, err = deltaSize(r)
	return src, dst, err == nil
}

func deltaSize(r io.ByteReader) (uint64, error) {
	var size uint64
	for shift := 0; shift < 64; shift += 7 {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		size |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			return size, nil
		}
	}
	return 0, errors.New("size overflow")
}

// commitParents returns a commit's parent IDs as git reads them (parse_commit_buffer): the object must start with a
// "tree <id>" line, and the parents are exactly the "parent <id>" lines that directly follow it. ok is false for a
// commit git would read differently or not at all: a missing or misplaced tree line, an ID that is not lower-case hex
// of the object format's length (hashLen bytes), a line not ending in a bare LF, an object that ends right after its
// tree or a parent line, a parent that is the tree, or another "tree" or "parent" header before the message. Such a
// commit cannot be used to prove ancestry.
func commitParents(commit []byte, hashLen int) (parents []string, ok bool) {
	idLen := 2 * hashLen
	// idLine reads "<prefix><id>\n" at the start of b and returns the ID and the rest. Like git, it wants at least one
	// more byte after the line: git refuses a commit that ends with its tree or a parent line.
	idLine := func(b []byte, prefix string) (id string, rest []byte, found, valid bool) {
		after, found := bytes.CutPrefix(b, []byte(prefix))
		if !found {
			return "", b, false, false
		}
		if len(after) <= idLen+1 || after[idLen] != '\n' || !validObjectID(string(after[:idLen])) {
			return "", b, true, false
		}
		return string(after[:idLen]), after[idLen+1:], true, true
	}
	tree, rest, _, valid := idLine(commit, "tree ")
	if !valid {
		return nil, false
	}
	parents = []string{}
	for {
		id, next, found, valid := idLine(rest, "parent ")
		if !found {
			break
		}
		if !valid || id == tree { // git refuses an object named both as the tree and as a parent
			return nil, false
		}
		parents = append(parents, id)
		rest = next
	}
	// The other headers, up to the first empty line, must not hold another tree or parent line. Continuation lines
	// (gpgsig, mergetag) start with a space and are not headers.
	for len(rest) > 0 {
		line, next, _ := bytes.Cut(rest, []byte("\n"))
		if len(line) == 0 {
			break // end of headers
		}
		if bytes.HasPrefix(line, []byte("tree")) || bytes.HasPrefix(line, []byte("parent")) {
			return nil, false
		}
		rest = next
	}
	return parents, true
}
