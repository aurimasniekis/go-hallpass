package upstream

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/aurimasniekis/go-hallpass/internal/gitproto/lfs"
)

func TestAuthCommandAccepts(t *testing.T) {
	for _, p := range []string{"owner/repo.git", "/owner/repo.git", "owner/repo", "a/b/c.git", "Own-er_1/re.po-2.git", ".github/x"} {
		got, err := authCommand(p, lfs.Upload)
		if want := "git-lfs-authenticate " + p + " upload"; err != nil || got != want {
			t.Errorf("%q: %q, %v", p, got, err)
		}
	}
}

func TestAuthCommandRejects(t *testing.T) {
	for _, p := range []string{
		"", "/", "owner/", "owner//repo", "//owner/repo", "owner/repo/", "a; rm -rf /", "a;rm", "$(x)", "`x`", "a|b", "a&b", "a>b", "a<b",
		"a\nb", "a\r\nb", "a\x00b", "a\tb", "--upload-pack=x", "-x/repo", "owner/-repo", "--upload-pack=touch /tmp/x",
		"owner/repo .git", " owner/repo", "owner/repo ", "'owner/repo.git'", "\"owner/repo.git\"", "owner/re'po", "owner/re\\po",
		"../x", "owner/../x", "owner/..", "owner/a..b", "./x", "owner/./x", "owner/repo*", "owner/re?po", "owner/{a,b}", "owner/~x", "owner/#x",
		"owner/repo!", "ünïcode/repo", "owner/rep\xe2\x80\xaeo",
	} {
		if got, err := authCommand(p, lfs.Download); err == nil {
			t.Errorf("%q accepted: %q", p, got)
		}
	}
}

func TestAuthCommandOperation(t *testing.T) {
	for _, op := range []lfs.Operation{"", "delete", "download; id", "UPLOAD", "download "} {
		if got, err := authCommand("o/r.git", op); err == nil {
			t.Errorf("operation %q accepted: %q", op, got)
		}
	}
}

// No accepted path can put a shell-significant byte into the command.
func TestAuthCommandNoMetacharacters(t *testing.T) {
	for _, p := range []string{"o/r.git", "/o/r.git", "a-b/c_d.e"} {
		got, err := authCommand(p, lfs.Download)
		if err != nil || strings.ContainsAny(got[len("git-lfs-authenticate "):len(got)-len(" download")], " \t\n'\"\\$`;&|<>(){}*?[]!~#") {
			t.Errorf("%q: %q, %v", p, got, err)
		}
	}
}

func TestAuthenticateRefusesBadPath(t *testing.T) {
	c := &Client{o: Options{Path: "a; rm -rf /", Operation: lfs.Download, Runner: failRunner{t}, RequestTimeout: 1e9}}
	if _, err := c.authenticate(t.Context()); err == nil {
		t.Fatal("authenticate accepted the path")
	}
}

type failRunner struct{ t *testing.T }

func (r failRunner) Run(_ context.Context, cmd string, _, _ io.Writer) (int, error) {
	r.t.Fatalf("the runner was called with %q", cmd)
	return 0, nil
}
