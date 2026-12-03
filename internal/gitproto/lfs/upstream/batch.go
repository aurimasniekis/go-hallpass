package upstream

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/gitproto/lfs"
)

const (
	// maxBatchResponse bounds a batch response body (100 objects with long signed URLs fit easily).
	maxBatchResponse = 8 << 20
	// maxSmallResponse bounds the bodies of verify, upload and error responses, which are discarded.
	maxSmallResponse = 64 << 10
	mediaType        = "application/vnd.git-lfs+json"
)

type batchRequestJSON struct {
	Operation string       `json:"operation"`
	Transfers []string     `json:"transfers"`
	Ref       *refJSON     `json:"ref,omitempty"`
	Objects   []objectJSON `json:"objects"`
	HashAlgo  string       `json:"hash_algo"`
}

type refJSON struct {
	Name string `json:"name"`
}

type objectJSON struct {
	OID  string `json:"oid"`
	Size int64  `json:"size"`
}

type batchResponseJSON struct {
	Transfer string            `json:"transfer"`
	HashAlgo string            `json:"hash_algo"`
	Objects  []batchObjectJSON `json:"objects"`
}

type batchObjectJSON struct {
	OID     string                  `json:"oid"`
	Size    int64                   `json:"size"`
	Actions map[string]authResponse `json:"actions"`
	Error   *struct {
		Code int `json:"code"`
	} `json:"error"`
}

// entry is what a batch answered for one object.
type entry struct {
	size int64
	// action is the download or upload action; nil for noop or a refusal.
	action *target
	// verify is the upload's verify action (optional).
	verify *target
	// err is the object's refusal (an upstreamError), if any.
	err error
	// putOK is set after a Put of this client whose size and SHA-256 matched.
	putOK bool
	// present is set when a repeated upload batch answered that the host already has the object.
	present bool
}

// batchRef is the ref sent to the host: only a full ref name (the agent's refname is informational and may be a bare
// prefix, T0).
func batchRef(ref string) *refJSON {
	if !strings.HasPrefix(ref, "refs/") || strings.HasSuffix(ref, "/") || len(ref) > 1024 {
		return nil
	}
	for _, r := range ref {
		if r < 0x21 || r == 0x7f {
			return nil
		}
	}
	return &refJSON{Name: ref}
}

// parseBatchResponse checks a batch response against the request and returns one entry per requested OID. An error
// is a failure of the whole batch; per-object problems (including URLs that fail the policy) are entry errors. No
// host-chosen text reaches an error other than validated host names.
func parseBatchResponse(body []byte, op lfs.Operation, objs []lfs.Object, p urlPolicy, now time.Time) (map[string]*entry, error) {
	if len(body) > maxBatchResponse {
		return nil, fail(502, nil, "the git host's LFS batch response is too large")
	}
	var r batchResponseJSON
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, fail(502, nil, "the git host's LFS batch response is not valid JSON")
	}
	if r.Transfer != "" && r.Transfer != "basic" {
		return nil, fail(502, nil, "the git host chose an unsupported LFS transfer adapter")
	}
	if r.HashAlgo != "" && r.HashAlgo != "sha256" {
		return nil, fail(502, nil, "the git host chose an unsupported LFS hash algorithm")
	}
	want := make(map[string]int64, len(objs))
	for _, o := range objs {
		want[o.OID] = o.Size
	}
	out := make(map[string]*entry, len(objs))
	for _, o := range r.Objects {
		size, ok := want[o.OID]
		if !ok {
			return nil, fail(502, nil, "the git host's LFS batch response names an object that was not requested")
		}
		if _, dup := out[o.OID]; dup {
			return nil, fail(502, nil, "the git host's LFS batch response names an object twice")
		}
		out[o.OID] = parseObject(o, size, op, p, now)
	}
	for _, o := range objs {
		if out[o.OID] == nil {
			out[o.OID] = &entry{size: o.Size, err: fail(502, nil, "the git host did not answer for the object")}
		}
	}
	return out, nil
}

func parseObject(o batchObjectJSON, size int64, op lfs.Operation, p urlPolicy, now time.Time) *entry {
	e := &entry{size: size}
	switch {
	case o.Error != nil:
		e.err = objectError(o.Error.Code)
		return e
	case o.Size != size:
		e.err = fail(502, nil, "the git host answered another size for the object")
		return e
	}
	name := "download"
	if op == lfs.Upload {
		name = "upload"
	}
	if a, ok := o.Actions[name]; ok {
		t, err := p.target(a, now)
		if err != nil {
			e.err = err
			return e
		}
		e.action = t
	}
	if v, ok := o.Actions["verify"]; ok && op == lfs.Upload && e.action != nil {
		t, err := p.target(v, now)
		if err != nil {
			e.action, e.err = nil, err
			return e
		}
		e.verify = t
	}
	if op == lfs.Download && e.action == nil {
		e.err = fail(502, nil, "the git host offered no download for the object")
	}
	return e
}

// objectError maps a per-object error code of the batch API to a fixed message.
func objectError(code int) error {
	switch code {
	case 404, 410:
		return fail(404, nil, "object does not exist on the git host")
	case 401, 403:
		return fail(403, nil, "the git host refused access to the object")
	case 413:
		return fail(413, nil, "the git host refused the object's size")
	case 422:
		return fail(422, nil, "the git host refused the object")
	case 507:
		return fail(507, nil, "the git host has no storage left for the object")
	default:
		return fail(502, nil, "the git host answered an error for the object")
	}
}
