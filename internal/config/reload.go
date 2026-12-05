package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Error classes of a failed reload. They are stable identifiers: audit events, metrics and status text carry the
// class and the key path, never the message, because messages may quote configuration values (ADR-0069 §4).
const (
	ReloadReadError       = "read_error"
	ReloadParseError      = "parse_error"
	ReloadUnknownKey      = "unknown_key"
	ReloadInvalidValue    = "invalid_value"
	ReloadRestartRequired = "restart_required"
	ReloadRefused         = "refused"
)

// maxConfigBytes bounds the configuration file, as in Load.
const maxConfigBytes = 1 << 20

// ReloadError is the error of LoadReload. Class and Key are safe to log and audit; Error() is the message and may
// quote configuration values, so do not put it into audit details, status files or API output.
type ReloadError struct {
	// Class is one of the Reload* constants.
	Class string
	// Key is the dotted key path the error is about (the first one when several), or empty when none applies.
	Key string
	// Keys lists the key paths the error is about, sorted. It is empty when none applies or none can be attributed
	// (read and parse errors, and validation problems that name no known key). For ReloadRestartRequired it is every
	// changed restart-only key.
	Keys []string
	// Err is the underlying error and carries the message.
	Err error
}

func (e *ReloadError) Error() string { return e.Err.Error() }
func (e *ReloadError) Unwrap() error { return e.Err }

// ReloadResult is what LoadReload learned from one read of the configuration file.
type ReloadResult struct {
	// Config is the new effective configuration (file plus environment, validated). Set whenever the file decoded
	// and validated, including when the error is ReloadRestartRequired.
	Config *Config
	// FileSHA256 is the hex SHA-256 of the file bytes that were decoded.
	FileSHA256 string
	// Reloadable lists the dotted key paths of reloadable keys whose effective value differs from the running one.
	Reloadable []string
	// RestartOnly lists the key paths of restart-only keys whose effective value differs from the running one.
	RestartOnly []string
	// Shadowed lists the key paths whose environment override (HALLPASS_*) makes the effective value differ from
	// the file's: the environment variable is set, the key is present in the file and the file asks for another value
	// than the one in force. A reload cannot change the environment.
	Shadowed []string
}

// reloadableKeys are the keys a reload may change at runtime (ADR-0069 §2). Every other key is restart-only.
// TestReloadClassification pins the classification of every key, so a new field must be classified deliberately.
var reloadableKeys = map[string]bool{
	"egress.allow_cidrs":            true,
	"egress.allow_special_cidrs":    true,
	"egress.source_addresses":       true,
	"git.lfs.allow_cidrs":           true,
	"git.lfs.allow_special_cidrs":   true,
	"api_proxy.allow_cidrs":         true,
	"api_proxy.allow_special_cidrs": true,
}

// IsReloadable reports whether the dotted key path may change through a reload.
func IsReloadable(key string) bool { return reloadableKeys[key] }

// AllKeys returns the dotted key path of every configuration leaf the walker visits, sorted.
func AllKeys() []string {
	var keys []string
	walk(reflect.ValueOf(Default()).Elem(), nil, func(p []string, _ reflect.Value) {
		keys = append(keys, strings.Join(p, "."))
	})
	sort.Strings(keys)
	return keys
}

// LoadReload reads the file at path once, decodes those bytes with the environment environ and validates them like
// Load, then compares the result with running: the configuration last applied, not the one the process started
// with, so the caller passes the previous result's Config after each successful reload and a repeated reload of an
// unchanged file reports no change. It reports the changed
// reloadable keys, the changed restart-only keys and the keys shadowed by the environment.
//
// Failures return a *ReloadError. When the only problem is a change of restart-only keys, the result is returned
// together with a ReloadRestartRequired error so the caller can still report the diff. path must not be empty.
func LoadReload(path string, environ []string, running *Config) (*ReloadResult, error) {
	if running == nil {
		return nil, &ReloadError{Class: ReloadRefused, Err: errors.New("reload needs the running configuration")}
	}
	if path == "" {
		return nil, &ReloadError{Class: ReloadReadError, Err: errors.New("no configuration file to reload")}
	}
	data, err := readConfigFile(path)
	if err != nil {
		return nil, &ReloadError{Class: ReloadReadError, Err: err}
	}
	sum := sha256.Sum256(data)
	res := &ReloadResult{FileSHA256: hex.EncodeToString(sum[:])}

	// The file's own values, before the environment, to find shadowed keys.
	fileOnly := Default()
	cfg := Default()
	for _, c := range []*Config{fileOnly, cfg} {
		if err := decode(bytes.NewReader(data), c); err != nil {
			return res, decodeError(path, data, err)
		}
	}
	if err := applyEnv(cfg, environ); err != nil {
		return res, environmentError(err)
	}
	inFile := keysInFile(data)
	if err := cfg.Validate(); err != nil {
		return res, validationError(err)
	}
	res.Config = cfg

	envSet := envVars(environ)
	newKeys, oldKeys, fileKeys := leaves(cfg), leaves(running), leaves(fileOnly)
	for _, k := range AllKeys() {
		if !sameValue(newKeys[k], oldKeys[k]) {
			if reloadableKeys[k] {
				res.Reloadable = append(res.Reloadable, k)
			} else {
				res.RestartOnly = append(res.RestartOnly, k)
			}
		}
		if _, ok := envSet[envName(strings.Split(k, "."))]; ok && inFile[k] && !sameValue(newKeys[k], fileKeys[k]) {
			res.Shadowed = append(res.Shadowed, k)
		}
	}
	if len(res.RestartOnly) > 0 {
		return res, &ReloadError{
			Class: ReloadRestartRequired,
			Key:   res.RestartOnly[0],
			Keys:  append([]string(nil), res.RestartOnly...),
			Err:   fmt.Errorf("restart required: restart-only keys changed: %s", strings.Join(res.RestartOnly, ", ")),
		}
	}
	return res, nil
}

func readConfigFile(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // operator-supplied config path
	if err != nil {
		return nil, fmt.Errorf("open config: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	if len(data) > maxConfigBytes {
		return nil, fmt.Errorf("read config: file is larger than %d bytes", maxConfigBytes)
	}
	return data, nil
}

func envVars(environ []string) map[string]string {
	env := map[string]string{}
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok && strings.HasPrefix(k, EnvPrefix) {
			env[k] = v
		}
	}
	return env
}

func leaves(cfg *Config) map[string]reflect.Value {
	m := map[string]reflect.Value{}
	walk(reflect.ValueOf(cfg).Elem(), nil, func(p []string, v reflect.Value) { m[strings.Join(p, ".")] = v })
	return m
}

// sameValue compares two leaves; an empty list equals a missing one. Order matters.
func sameValue(a, b reflect.Value) bool {
	if a.Kind() == reflect.Slice && b.Kind() == reflect.Slice && a.Len() == 0 && b.Len() == 0 {
		return true
	}
	return reflect.DeepEqual(a.Interface(), b.Interface())
}

var unknownFieldRE = regexp.MustCompile(`line (\d+): field (\S+) not found in type`)

// keySegmentRE is what a key path segment may look like. Anything else in an error text may be a configuration value
// (a mis-indented list item parses as a field name), so it never becomes a key.
var keySegmentRE = regexp.MustCompile(`^[a-z0-9_]+$`)

func decodeError(path string, data []byte, err error) *ReloadError {
	wrapped := fmt.Errorf("parse %s: %w", path, err)
	if m := unknownFieldRE.FindStringSubmatch(err.Error()); m != nil {
		line, _ := strconv.Atoi(m[1])
		key := unknownKeyPath(data, line, m[2])
		re := &ReloadError{Class: ReloadUnknownKey, Err: wrapped}
		if key != "" {
			re.Key, re.Keys = key, []string{key}
		}
		return re
	}
	return &ReloadError{Class: ReloadParseError, Err: wrapped}
}

// unknownKeyPath returns the full dotted path of the mapping key called name on the given line, or "" when it cannot
// be found or any segment is not a plain key name.
func unknownKeyPath(data []byte, line int, name string) string {
	var doc yaml.Node
	if yaml.Unmarshal(data, &doc) != nil || len(doc.Content) == 0 {
		return ""
	}
	var find func(n *yaml.Node, prefix []string) []string
	find = func(n *yaml.Node, prefix []string) []string {
		if n.Kind != yaml.MappingNode {
			return nil
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			p := append(append([]string(nil), prefix...), k.Value)
			if k.Line == line && k.Value == name {
				return p
			}
			if r := find(v, p); r != nil {
				return r
			}
		}
		return nil
	}
	p := find(doc.Content[0], nil)
	for _, s := range p {
		if !keySegmentRE.MatchString(s) {
			return ""
		}
	}
	return strings.Join(p, ".")
}

// keysInFile reports which known configuration keys the file sets explicitly.
func keysInFile(data []byte) map[string]bool {
	out := map[string]bool{}
	var doc yaml.Node
	if yaml.Unmarshal(data, &doc) != nil || len(doc.Content) == 0 {
		return out
	}
	for _, k := range AllKeys() {
		n := doc.Content[0]
		for _, seg := range strings.Split(k, ".") {
			var next *yaml.Node
			if n.Kind == yaml.MappingNode {
				for i := 0; i+1 < len(n.Content); i += 2 {
					if n.Content[i].Value == seg {
						next = n.Content[i+1]
					}
				}
			}
			if n = next; n == nil {
				break
			}
		}
		out[k] = n != nil
	}
	return out
}

var envErrRE = regexp.MustCompile(`^environment (HALLPASS_[A-Z0-9_]+):`)

func environmentError(err error) *ReloadError {
	re := &ReloadError{Class: ReloadInvalidValue, Err: err}
	if m := envErrRE.FindStringSubmatch(err.Error()); m != nil {
		for _, k := range AllKeys() {
			if envName(strings.Split(k, ".")) == m[1] {
				re.Key, re.Keys = k, []string{k}
			}
		}
	}
	return re
}

// validationError attributes each validation problem to the key path it starts with. Problems are free text, so a
// problem that names no known key leaves Key empty.
func validationError(err error) *ReloadError {
	re := &ReloadError{Class: ReloadInvalidValue, Err: err}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		return re
	}
	keys := AllKeys()
	seen := map[string]bool{}
	for _, p := range ve.Problems {
		best := ""
		for _, k := range keys {
			if len(k) > len(best) && strings.HasPrefix(p, k) &&
				(len(p) == len(k) || strings.ContainsRune(" [.:", rune(p[len(k)]))) {
				best = k
			}
		}
		if best != "" && !seen[best] {
			seen[best] = true
			re.Keys = append(re.Keys, best)
		}
	}
	sort.Strings(re.Keys)
	if len(re.Keys) > 0 {
		re.Key = re.Keys[0]
	}
	return re
}
