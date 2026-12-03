package inventory

import (
	"encoding/json"
	"strings"
	"testing"
)

// A profile never gains Git LFS without an explicit opt-in: absent block, absent enabled and false all read as off.
func TestGitRulesLFSOptInJSON(t *testing.T) {
	for name, in := range map[string]string{
		"legacy row":        `{"repos":["acme/api"],"push":{"branches":["agent/**"]}}`,
		"empty block":       `{"repos":["acme/api"],"lfs":{}}`,
		"limits only":       `{"repos":["acme/api"],"lfs":{"max_object_bytes":1048576}}`,
		"null block":        `{"repos":["acme/api"],"lfs":null}`,
		"explicit disabled": `{"repos":["acme/api"],"lfs":{"enabled":false}}`,
	} {
		var g GitRules
		if err := json.Unmarshal([]byte(in), &g); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if g.LFSEnabled() {
			t.Errorf("%s must read as LFS off", name)
		}
	}
	var on GitRules
	if err := json.Unmarshal([]byte(`{"repos":["acme/api"],"lfs":{"enabled":true}}`), &on); err != nil || !on.LFSEnabled() {
		t.Fatalf("explicit true: %v %+v", err, on)
	}
	var nilRules *GitRules
	if nilRules.LFSEnabled() {
		t.Fatal("nil rules must be off")
	}
}

func TestGitRulesThinPushBasesJSON(t *testing.T) {
	// A row stored before the field existed reads as false.
	var legacy GitRules
	if err := json.Unmarshal([]byte(`{"repos":["acme/api"],"push":{"branches":["agent/**"]}}`), &legacy); err != nil {
		t.Fatal(err)
	}
	if legacy.ThinPushBases {
		t.Fatal("legacy row must read thin_push_bases as false")
	}
	// Round trip with the field set.
	b, err := json.Marshal(&GitRules{Repos: []string{"acme/api"}, ThinPushBases: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"thin_push_bases":true`) {
		t.Fatalf("not serialized: %s", b)
	}
	var back GitRules
	if err := json.Unmarshal(b, &back); err != nil || !back.ThinPushBases {
		t.Fatalf("round trip: %v %+v", err, back)
	}
	// False is omitted, so unchanged profiles keep their stored JSON.
	if b, _ := json.Marshal(&GitRules{Repos: []string{"x/y"}}); strings.Contains(string(b), "thin_push_bases") {
		t.Fatalf("false must be omitted: %s", b)
	}
}
