package httpapi

import (
	"database/sql"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aurimasniekis/go-hallpass/internal/store/db"
)

// A git-lfs-transfer channel reports its direction; other channels omit the field.
func TestChannelDTOGitLFSOperation(t *testing.T) {
	ch := db.SshChannel{ID: "chn_1", Kind: "exec", GitService: sql.NullString{String: "git-lfs-transfer", Valid: true},
		GitLfsOperation: sql.NullString{String: "upload", Valid: true}}
	b, err := json.Marshal(channel(ch))
	if err != nil || !strings.Contains(string(b), `"git_lfs_operation":"upload"`) || !strings.Contains(string(b), `"git_service":"git-lfs-transfer"`) {
		t.Fatalf("lfs channel: %s %v", b, err)
	}
	b, _ = json.Marshal(channel(db.SshChannel{ID: "chn_2", Kind: "exec"}))
	if strings.Contains(string(b), "git_lfs_operation") {
		t.Fatalf("non-lfs channel carries git_lfs_operation: %s", b)
	}
}
