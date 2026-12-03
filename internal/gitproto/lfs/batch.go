package lfs

import (
	"strings"
	"unicode/utf8"
)

const (
	maxRefLen      = 1024
	maxOIDLineLen  = 1024
	maxOIDLineKeys = 8
)

// batchLimits are the bounds parseBatch enforces.
type batchLimits struct {
	maxObjects     int
	maxObjectBytes int64
}

// parseBatch checks the arguments and object lines of a batch command. Every error is a *StatusError.
//
// transfer=ssh and hash-algo=sha256 are required (git-lfs 3.8.0 sends both, T0); other arguments are ignored, as
// are unknown key=value pairs on object lines (ssh_adapter.md). The refname is informational and not interpreted.
func parseBatch(args []string, lines []string, lim batchLimits) (ref string, objs []Object, err error) {
	m, err := parseArgs(args)
	if err != nil {
		return "", nil, err
	}
	if m["transfer"] != "ssh" {
		return "", nil, NewStatusError(400, "transfer=ssh is required")
	}
	if m["hash-algo"] != "sha256" {
		return "", nil, NewStatusError(400, "hash-algo=sha256 is required")
	}
	ref = m["refname"]
	if len(ref) > maxRefLen || !utf8.ValidString(ref) {
		return "", nil, NewStatusError(400, "invalid refname")
	}
	if len(lines) > lim.maxObjects {
		return "", nil, NewStatusError(413, "too many objects in a batch (limit %d)", lim.maxObjects)
	}
	seen := make(map[string]struct{}, len(lines))
	objs = make([]Object, 0, len(lines))
	for _, l := range lines {
		fields := strings.Split(l, " ")
		if len(fields) < 2 || len(fields) > 2+maxOIDLineKeys {
			return "", nil, NewStatusError(400, "malformed object line")
		}
		if !validOID(fields[0]) {
			return "", nil, NewStatusError(400, "invalid oid")
		}
		size, ok := parseSize(fields[1])
		if !ok {
			return "", nil, NewStatusError(400, "invalid size for %s", fields[0])
		}
		for _, kv := range fields[2:] {
			k, _, ok := strings.Cut(kv, "=")
			if !ok || !isKey(k) {
				return "", nil, NewStatusError(400, "malformed object line")
			}
		}
		if size > lim.maxObjectBytes {
			return "", nil, NewStatusError(413, "object %s is larger than the limit of %d bytes", fields[0], lim.maxObjectBytes)
		}
		if _, dup := seen[fields[0]]; dup {
			return "", nil, NewStatusError(400, "duplicate oid %s", fields[0])
		}
		seen[fields[0]] = struct{}{}
		objs = append(objs, Object{OID: fields[0], Size: size})
	}
	return ref, objs, nil
}
