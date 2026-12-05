package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// restartOnlyKeys classifies every configuration key that a reload may not change. Together with the reloadable
// keys it must cover every key the walker visits: add a new field here (or to reloadableKeys) deliberately.
var restartOnlyKeys = []string{
	"access.duration_presets",
	"access.enforcement_tick",
	"access.max_grant_duration",
	"access.max_pending_per_agent",
	"access.min_remaining_to_connect",
	"access.pending_expiry",
	"access.requests_per_agent_hour",
	"access.wait_timeout_default",
	"access.wait_timeout_max",
	"api_proxy.enabled",
	"auth.password_min_bytes",
	"auth.reauth_window",
	"auth.session_absolute_timeout",
	"auth.session_idle_timeout",
	"console.terminal",
	"data_dir",
	"dev.auth",
	"dev.insecure_http",
	"dev.seed_file",
	"events.pulse.ca_file",
	"events.pulse.creds_file",
	"events.pulse.enabled",
	"events.pulse.source",
	"events.pulse.url",
	"git.lfs.enabled",
	"git.lfs.idle_timeout",
	"git.lfs.max_batch_objects",
	"git.lfs.max_batches_per_channel",
	"git.lfs.max_bytes_per_channel",
	"git.lfs.max_object_bytes",
	"git.lfs.request_timeout",
	"git.thin_push_bases.enabled",
	"git.thin_push_bases.max_bases",
	"git.thin_push_bases.max_concurrent",
	"git.thin_push_bases.max_concurrent_per_agent",
	"git.thin_push_bases.max_fetch_bytes",
	"git.thin_push_bases.timeout",
	"http.listen",
	"http.metrics_listen",
	"http.tls_cert_file",
	"http.tls_key_file",
	"http.trusted_proxies",
	"kek.file",
	"kek.source",
	"log.audit_file",
	"log.format",
	"log.level",
	"mode",
	"public_url",
	"rbac.approver_recording_play",
	"rbac.approvers_can_lockdown",
	"rbac.auditor_address_read",
	"rbac.auditor_recording_export",
	"recording.block_timeout",
	"recording.default_retention",
	"recording.durability",
	"recording.flush_interval",
	"recording.queue_bytes",
	"recording.queue_records",
	"recording.retention_classes",
	"recording.segment_max_age",
	"recording.segment_max_bytes",
	"shutdown.drain_timeout",
	"ssh.ban.allow_cidrs",
	"ssh.ban.duration",
	"ssh.ban.enabled",
	"ssh.ban.max_duration",
	"ssh.ban.max_failures",
	"ssh.ban.window",
	"ssh.dial_timeout",
	"ssh.env_allow",
	"ssh.handshake_timeout",
	"ssh.idle_timeout",
	"ssh.keepalive_interval",
	"ssh.keepalive_max_missed",
	"ssh.listen",
	"ssh.max_auth_tries",
	"ssh.max_channels_per_connection",
	"ssh.max_connections_per_agent",
	"ssh.max_unauthenticated",
	"ssh.max_unauthenticated_per_ip",
	"ssh.public_address",
	"storage.alert_percent",
	"storage.allow_network_fs",
	"storage.min_free_bytes",
	"storage.min_free_percent",
	"storage.pre_migration_snapshots",
	"telemetry.otlp_endpoint",
	"telemetry.prometheus",
}

func TestReloadClassification(t *testing.T) {
	var classified []string
	classified = append(classified, restartOnlyKeys...)
	for k := range reloadableKeys {
		if slices.Contains(restartOnlyKeys, k) {
			t.Errorf("%s is listed as both reloadable and restart-only", k)
		}
		classified = append(classified, k)
	}
	slices.Sort(classified)
	all := AllKeys()
	for _, k := range all {
		if !slices.Contains(classified, k) {
			t.Errorf("config key %s is not classified: add it to reloadableKeys or restartOnlyKeys in reload_test.go", k)
		}
	}
	for _, k := range classified {
		if !slices.Contains(all, k) {
			t.Errorf("classified key %s is not a config key", k)
		}
	}
}

func reloadSetup(t *testing.T, running string) *Config {
	t.Helper()
	cfg, err := Load(writeFile(t, running), nil)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func reloadErr(t *testing.T, err error) *ReloadError {
	t.Helper()
	var re *ReloadError
	if !errors.As(err, &re) {
		t.Fatalf("expected ReloadError, got %v", err)
	}
	return re
}

func TestLoadReload(t *testing.T) {
	const secret = "203.0.113.77/32"
	base := minimalProd + "egress:\n  allow_cidrs: [10.0.0.0/8]\n"
	tests := []struct {
		name        string
		file        string
		env         []string
		class       string
		key         string
		reloadable  []string
		restartOnly []string
		shadowed    []string
	}{
		{name: "no change", file: base},
		{name: "reloadable only", file: minimalProd + "egress:\n  allow_cidrs: [10.0.0.0/8, 192.168.0.0/16]\n  source_addresses: [198.51.100.1/32]\napi_proxy:\n  allow_cidrs: [8.8.8.0/24]\n",
			reloadable: []string{"api_proxy.allow_cidrs", "egress.allow_cidrs", "egress.source_addresses"}},
		{name: "restart only", file: base + "ssh:\n  dial_timeout: 7s\n",
			class: ReloadRestartRequired, key: "ssh.dial_timeout", restartOnly: []string{"ssh.dial_timeout"}},
		{name: "mixed is rejected as a whole", file: minimalProd + "egress:\n  allow_cidrs: [172.16.0.0/12]\nssh:\n  dial_timeout: 7s\n",
			class: ReloadRestartRequired, key: "ssh.dial_timeout",
			reloadable: []string{"egress.allow_cidrs"}, restartOnly: []string{"ssh.dial_timeout"}},
		{name: "environment shadows a changed key", file: minimalProd + "egress:\n  allow_cidrs: [172.16.0.0/12]\n",
			env: []string{"HALLPASS_EGRESS_ALLOW_CIDRS=10.0.0.0/8"}, shadowed: []string{"egress.allow_cidrs"}},
		{name: "environment set but the file is silent is not shadowed", file: base + "ssh:\n  dial_timeout: 7s\n",
			env:   []string{"HALLPASS_EGRESS_SOURCE_ADDRESSES=198.51.100.9/32"},
			class: ReloadRestartRequired, key: "ssh.dial_timeout", restartOnly: []string{"ssh.dial_timeout"}, reloadable: []string{"egress.source_addresses"}},
		{name: "environment equal to the file is not shadowed", file: base,
			env: []string{"HALLPASS_EGRESS_ALLOW_CIDRS=10.0.0.0/8"}},
		{name: "invalid CIDR", file: minimalProd + "egress:\n  allow_cidrs: [" + secret + "x]\n",
			class: ReloadInvalidValue, key: "egress.allow_cidrs"},
		{name: "unknown key", file: base + "egres:\n  x: 1\n", class: ReloadUnknownKey, key: "egres"},
		{name: "nested unknown key is a full path", file: minimalProd + "egress:\n  allow_cdirs: [10.0.0.0/8]\n", class: ReloadUnknownKey, key: "egress.allow_cdirs"},
		{name: "syntax error", file: "public_url: [\n", class: ReloadParseError},
		{name: "bad environment value", file: base, env: []string{"HALLPASS_API_PROXY_ENABLED=maybe"},
			class: ReloadInvalidValue, key: "api_proxy.enabled"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			running := reloadSetup(t, base)
			if len(tc.env) > 0 && tc.class == "" {
				running, _ = Load(writeFile(t, base), tc.env)
			}
			path := writeFile(t, tc.file)
			res, err := LoadReload(path, tc.env, running)
			if tc.class == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				re := reloadErr(t, err)
				if re.Class != tc.class || re.Key != tc.key {
					t.Fatalf("class %q key %q, want %q %q", re.Class, re.Key, tc.class, tc.key)
				}
				if strings.Contains(re.Class+re.Key+strings.Join(re.Keys, ","), "203.0.113") {
					t.Fatal("value leaked into class or key")
				}
			}
			if !slices.Equal(res.Reloadable, tc.reloadable) || !slices.Equal(res.RestartOnly, tc.restartOnly) ||
				!slices.Equal(res.Shadowed, tc.shadowed) {
				t.Fatalf("reloadable %v restart-only %v shadowed %v", res.Reloadable, res.RestartOnly, res.Shadowed)
			}
			raw, _ := os.ReadFile(path)
			sum := sha256.Sum256(raw)
			if res.FileSHA256 != hex.EncodeToString(sum[:]) {
				t.Fatal("hash differs from the SHA-256 of the file")
			}
		})
	}
}

func TestLoadReloadMissingFile(t *testing.T) {
	_, err := LoadReload(filepath.Join(t.TempDir(), "absent.yaml"), nil, Default())
	if re := reloadErr(t, err); re.Class != ReloadReadError || re.Key != "" {
		t.Fatalf("got %+v", re)
	}
}

func TestLoadReloadUnknownKeyNeverQuotesValues(t *testing.T) {
	// A mapping key that is really a value (a mis-indented list item) must not be reported as a key.
	file := minimalProd + "egress:\n  allow_cidrs: [10.0.0.0/8]\n  203.0.113.77/32: x\n"
	_, err := LoadReload(writeFile(t, file), nil, Default())
	re := reloadErr(t, err)
	if re.Class != ReloadUnknownKey || re.Key != "" || len(re.Keys) != 0 {
		t.Fatalf("class %q key %q keys %v", re.Class, re.Key, re.Keys)
	}
}

func TestLoadReloadRunningIsLastApplied(t *testing.T) {
	startup := reloadSetup(t, minimalProd)
	path := writeFile(t, minimalProd+"egress:\n  allow_cidrs: [10.0.0.0/8]\n")
	res, err := LoadReload(path, nil, startup)
	if err != nil || !slices.Equal(res.Reloadable, []string{"egress.allow_cidrs"}) {
		t.Fatalf("first reload: %v %+v", err, res)
	}
	again, err := LoadReload(path, nil, res.Config)
	if err != nil || len(again.Reloadable) != 0 || len(again.RestartOnly) != 0 {
		t.Fatalf("repeated reload reports a change: %v %+v", err, again)
	}
}

func TestConfigFileSizeLimit(t *testing.T) {
	big := minimalProd + "# " + strings.Repeat("x", maxConfigBytes) + "\n"
	path := writeFile(t, big)
	if _, err := Load(path, nil); err == nil {
		t.Fatal("Load accepted an oversize file")
	}
	_, err := LoadReload(path, nil, Default())
	if re := reloadErr(t, err); re.Class != ReloadReadError {
		t.Fatalf("class %q", re.Class)
	}
}
