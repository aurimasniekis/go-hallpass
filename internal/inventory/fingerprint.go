package inventory

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"slices"
	"strconv"
)

// SettingsKind selects the role fields a running channel of one kind uses and cannot adopt mid-channel
// (ADR-0067 item 2).
type SettingsKind string

// Settings kinds.
const (
	SettingsShell        SettingsKind = "shell"         // shell and exec channels, and web terminals
	SettingsFileTransfer SettingsKind = "file-transfer" // SFTP and scp over SFTP
	SettingsGitRead      SettingsKind = "git-read"      // git fetch and archive
	SettingsGitPush      SettingsKind = "git-push"      // git push
	SettingsGitLFS       SettingsKind = "git-lfs"       // Git LFS transfers
	SettingsAPI          SettingsKind = "api"           // API tunnel channels: none (the rules apply per request)
)

// settingsEncoding versions the fingerprint encoding. Changing the encoding needs a new version; live channels do not
// survive a restart, so a new version never compares against fingerprints taken with an older one.
const settingsEncoding = "hallpass.role-settings.v1"

// SettingsFingerprint returns a canonical SHA-256 fingerprint (hex) of the role settings a running channel of kind k
// uses (ADR-0067 item 2). It is computed over a fixed, versioned encoding of the normalized values, never over the
// stored JSON: pattern lists are sets (de-duplicated and sorted), an absent git.lfs encodes as disabled with zero
// limits and absent booleans as false, so re-saving an identical role yields the same fingerprint. Push rules must
// compile; an unknown kind or rules that do not compile return an error (the caller fails closed).
func (r *Role) SettingsFingerprint(k SettingsKind) (string, error) {
	e := settingsEncoder{h: sha256.New()}
	e.field("encoding", settingsEncoding)
	e.field("kind", string(k))
	switch k {
	case SettingsShell:
		e.field("remote_user", r.RemoteUser)
		e.field("recording_mode", r.RecordingMode)
		e.bool("record_input", r.RecordInput)
	case SettingsFileTransfer:
		e.field("remote_user", r.RemoteUser)
		e.field("recording_mode", r.RecordingMode)
	case SettingsGitRead:
		e.field("remote_user", r.RemoteUser)
	case SettingsGitPush:
		e.field("remote_user", r.RemoteUser)
		var g GitRules
		if r.Git != nil {
			g = *r.Git
		}
		if _, err := g.Push.Compile(); err != nil {
			return "", fmt.Errorf("push rules: %w", err)
		}
		e.set("push.branches", g.Push.Branches)
		e.set("push.protected_branches", g.Push.ProtectedBranches)
		e.set("push.tags", g.Push.Tags)
		e.bool("push.allow_delete", g.Push.AllowDelete)
		e.bool("push.allow_force_push", g.Push.AllowForcePush)
	case SettingsGitLFS:
		e.field("remote_user", r.RemoteUser)
		var l GitLFSRules
		if r.Git != nil && r.Git.LFS != nil {
			l = *r.Git.LFS
		}
		e.bool("lfs.enabled", l.Enabled)
		e.field("lfs.max_object_bytes", strconv.FormatInt(l.MaxObjectBytes, 10))
		e.field("lfs.max_batches", strconv.Itoa(l.MaxBatches))
	case SettingsAPI:
	default:
		return "", fmt.Errorf("unknown settings kind %q", k)
	}
	return hex.EncodeToString(e.h.Sum(nil)), nil
}

// settingsEncoder writes length-prefixed name/value pairs, so no two different field sequences encode the same bytes.
type settingsEncoder struct {
	h hash.Hash
}

func (e settingsEncoder) bytes(s string) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(s)))
	_, _ = e.h.Write(n[:])
	_, _ = e.h.Write([]byte(s))
}

func (e settingsEncoder) field(name, value string) {
	e.bytes(name)
	e.bytes(value)
}

func (e settingsEncoder) bool(name string, v bool) { e.field(name, strconv.FormatBool(v)) }

// set encodes a pattern list as a set: sorted, without duplicates, with its size.
func (e settingsEncoder) set(name string, values []string) {
	s := slices.Clone(values)
	slices.Sort(s)
	s = slices.Compact(s)
	e.field(name, strconv.Itoa(len(s)))
	for _, v := range s {
		e.bytes(v)
	}
}
