package inventory

import (
	"database/sql"
	"encoding/json"
	"slices"
	"strings"

	"github.com/aurimasniekis/go-hallpass/internal/apperr"
	"github.com/aurimasniekis/go-hallpass/internal/gitproto/lfs/upstream"
)

// GitRemote holds the settings of a git remote (a server of kind git) that are not part of an access profile.
type GitRemote struct {
	LFS GitRemoteLFS `json:"lfs"`
}

// GitRemoteLFS restricts the URLs the git host may send for Git LFS (ADR-0065, docs/security/git-lfs.md §3.2).
type GitRemoteLFS struct {
	// Hosts lists the host names the batch API, verify and storage URLs may use: exact names or "*.domain"
	// (one or more labels in front of a domain of at least two labels). Empty allows any public host name; the
	// egress policy (git.lfs.allow_cidrs) applies either way.
	Hosts []string `json:"hosts"`
}

// MaxLFSHosts bounds GitRemoteLFS.Hosts.
const MaxLFSHosts = 32

// LFSHosts returns the remote's LFS host list (nil when none is set).
func (g *GitRemote) LFSHosts() []string {
	if g == nil {
		return nil
	}
	return g.LFS.Hosts
}

func normalizeGitRemote(g *GitRemote) *GitRemote {
	if g == nil {
		return nil
	}
	hosts := make([]string, 0, len(g.LFS.Hosts))
	for _, h := range g.LFS.Hosts {
		hosts = append(hosts, strings.ToLower(strings.TrimSpace(h)))
	}
	slices.Sort(hosts)
	return &GitRemote{LFS: GitRemoteLFS{Hosts: slices.Compact(hosts)}}
}

func validateGitRemote(v *apperr.Validation, g *GitRemote) {
	if g == nil {
		return
	}
	if len(g.LFS.Hosts) > MaxLFSHosts {
		v.Add("git.lfs.hosts", "at most %d host names", MaxLFSHosts)
		return
	}
	if err := upstream.ValidateHosts(g.LFS.Hosts); err != nil {
		v.Add("git.lfs.hosts", "%s (use exact host names or *.domain patterns)", err.Error())
	}
}

func gitRemoteJSON(g *GitRemote) sql.NullString {
	if g == nil {
		return sql.NullString{}
	}
	b, _ := json.Marshal(g)
	return sql.NullString{String: string(b), Valid: true}
}
