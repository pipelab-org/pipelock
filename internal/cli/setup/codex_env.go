// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/luckyPipewrench/pipelock/internal/discover"
	"github.com/luckyPipewrench/pipelock/internal/mcp"
)

// codexEnvNames holds both local whitelist forms from the Codex config
// reference: strings and {name, source: "local"}.
type codexEnvNames []string

// codexNonLocalEnvReason is reported for a server whose whitelist has any
// other entry (remote source, missing source or unknown shape). The local
// wrapper cannot honor those sources, so the server is left unchanged.
const codexNonLocalEnvReason = `env_vars entries without source = "local" cannot be forwarded by the local wrapper; wrap or unwrap this server in config.toml manually`

// UnmarshalJSON decodes env_vars per server. Remote sources must not be
// turned into local inheritance by dropping their source declaration, and one
// such server must not stop install or remove for the others.
func (t *codexMCPTransport) UnmarshalJSON(data []byte) error {
	type plain codexMCPTransport
	var decoded struct {
		plain
		EnvVars json.RawMessage `json:"env_vars"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*t = codexMCPTransport(decoded.plain)
	if len(decoded.EnvVars) == 0 || string(decoded.EnvVars) == "null" {
		return nil
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(decoded.EnvVars, &entries); err != nil {
		return errors.New("invalid Codex env_vars whitelist; repair config.toml before retrying")
	}
	for _, raw := range entries {
		var name string
		if err := json.Unmarshal(raw, &name); err == nil {
			t.EnvVars = append(t.EnvVars, name)
			continue
		}
		var entry struct {
			Name   string `json:"name"`
			Source string `json:"source"`
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&entry); err != nil || entry.Source != "local" {
			t.EnvVarsNonLocal = true
			continue
		}
		t.EnvVars = append(t.EnvVars, entry.Name)
	}
	return nil
}

// codexEnvKeys combines literal declarations and Codex's name-only whitelist.
// Name syntax matches the child-environment contract in internal/mcpwrap,
// additionally excluding a leading dash because names also reach --env flags.
func codexEnvKeys(transport codexMCPTransport) (map[string]string, error) {
	env := make(map[string]string, len(transport.Env)+len(transport.EnvVars))
	for key := range transport.Env {
		env[key] = ""
	}
	for _, key := range transport.EnvVars {
		env[key] = ""
	}
	for key := range env {
		if key == "" || strings.HasPrefix(key, "-") || strings.ContainsAny(key, "=\x00") {
			return nil, errors.New("invalid Codex environment variable name: empty, leading dash, equals sign or NUL; correct the name before retrying")
		}
	}
	return env, nil
}

// validateCodexEnv refuses to convert a literal unless inheritance preserves
// its value. Only the key is included in diagnostics, even on mismatches.
func validateCodexEnv(transport codexMCPTransport) error {
	keys, err := codexEnvKeys(transport)
	if err != nil {
		return err
	}
	if err := validateCodexForwarding(keys); err != nil {
		return err
	}
	for key, value := range transport.Env {
		inherited, present := os.LookupEnv(key)
		if !present || inherited != value {
			return fmt.Errorf("environment variable %q must be exported with its configured value in the environment running setup and Codex; load it from a secret store or file into setup and the launcher environment (IDE, desktop launcher or systemd EnvironmentFile/profile), then retry; do not type the value on a command line", key)
		}
	}
	return nil
}

func codexConfigPath() (string, error) {
	home := os.Getenv(discover.EnvCodexHome)
	if home == "" {
		userHome, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("finding Codex home: %w", err)
		}
		return filepath.Join(userHome, ".codex", "config.toml"), nil
	}
	// The setup commands run Codex in our working directory.
	home, err := discover.CodexHome(home)
	if err != nil {
		return "", fmt.Errorf("resolving Codex home: %w", err)
	}
	return filepath.Join(home, "config.toml"), nil
}

func readCodexConfig() (string, map[string]any, error) {
	path, err := codexConfigPath()
	if err != nil {
		return "", nil, err
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return "", nil, fmt.Errorf("reading Codex config: %w", err)
	}
	// Codex writes through a symlinked config.toml; replacing the link with a
	// regular file would detach it from the operator's managed copy.
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return "", nil, fmt.Errorf("resolving Codex config: %w", err)
	}
	var document map[string]any
	if _, err := toml.Decode(string(data), &document); err != nil {
		// TOML errors can quote a line containing credentials.
		return "", nil, errors.New("cannot parse Codex config; repair config.toml before retrying (parser details withheld to protect environment values)")
	}
	return path, document, nil
}

// encodeCodexConfig re-encodes the whole document and refuses unless decoding
// the output yields the same data. Comments and layout are still normalized.
func encodeCodexConfig(document map[string]any) ([]byte, error) {
	var output bytes.Buffer
	if err := toml.NewEncoder(&output).Encode(preserveTOMLLocalTimes(document)); err != nil {
		return nil, errors.New("cannot encode Codex config")
	}
	var reparsed map[string]any
	if _, err := toml.Decode(output.String(), &reparsed); err != nil ||
		!reflect.DeepEqual(canonicalTOML(document), canonicalTOML(reparsed)) {
		return nil, errors.New("cannot rewrite Codex config without changing other settings; edit the server entry by hand")
	}
	return output.Bytes(), nil
}

// The TOML library decodes local date/time values in the host's UTC offset and
// encodes them converted to UTC, shifting their wall-clock text. It also writes
// a numeric zero offset (+00:00) as Z, which reparses in a different location.
// tomlTimeText writes the decoded text back in its original form.
type tomlTimeText string

func (t tomlTimeText) MarshalTOML() ([]byte, error) { return []byte(t), nil }

var tomlLocalLayouts = map[string]string{
	"datetime-local": "2006-01-02T15:04:05.999999999",
	"date-local":     "2006-01-02",
	"time-local":     "15:04:05.999999999",
}

// tomlNumericOffsetLayout renders a zero offset as +00:00 rather than Z.
const tomlNumericOffsetLayout = "2006-01-02T15:04:05.999999999-07:00"

func preserveTOMLLocalTimes(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			out[key] = preserveTOMLLocalTimes(item)
		}
		return out
	case []map[string]any:
		out := make([]map[string]any, len(v))
		for i, item := range v {
			out[i], _ = preserveTOMLLocalTimes(item).(map[string]any)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = preserveTOMLLocalTimes(item)
		}
		return out
	case time.Time:
		if layout, local := tomlLocalLayouts[v.Location().String()]; local {
			return tomlTimeText(v.Format(layout))
		}
		// The decoder returns time.UTC only for a Z suffix.
		if v.Location() != time.UTC {
			return tomlTimeText(v.Format(tomlNumericOffsetLayout))
		}
	}
	return value
}

// tomlScalar compares values whose Go form is not comparable as decoded:
// wall-clock text and zone for times, and formatted text for floats (NaN).
type tomlScalar struct{ kind, text string }

func canonicalTOML(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			out[key] = canonicalTOML(item)
		}
		return out
	case time.Time:
		layout, local := tomlLocalLayouts[v.Location().String()]
		if !local {
			layout = time.RFC3339Nano
		}
		return tomlScalar{kind: "time:" + v.Location().String(), text: v.Format(layout)}
	case float64:
		return tomlScalar{kind: "float", text: strconv.FormatFloat(v, 'g', -1, 64)}
	}
	// Decoding yields []any or []map[string]any; written values may be typed.
	if rv := reflect.ValueOf(value); rv.Kind() == reflect.Slice {
		out := make([]any, rv.Len())
		for i := range out {
			out[i] = canonicalTOML(rv.Index(i).Interface())
		}
		return out
	}
	return value
}

// codexTransportFields are the entry fields codexMCPTransport already carries.
var codexTransportFields = []string{"command", "args", "env", "env_vars", "url", "type"}

// codexSignInSettings are the entry fields for Codex's own MCP sign-in.
var codexSignInSettings = []string{"scopes", "oauth_resource", "oauth", "auth", "http_headers_helper"}

// codexHTTPSettings are the entry fields Codex accepts only beside a url. With
// one on a stdio server, even an empty one, it refuses the whole config.
var codexHTTPSettings = []string{"http_headers", "env_http_headers", "bearer_token_env_var"}

// loadCodexSettings adds the fields that `codex mcp list` leaves out. A server
// registered outside the user's config.toml has none to add.
func loadCodexSettings(servers []codexMCPServer) ([]codexMCPServer, error) {
	if len(servers) == 0 {
		return servers, nil
	}
	_, document, err := readCodexConfig()
	if errors.Is(err, os.ErrNotExist) {
		return servers, nil
	}
	if err != nil {
		return nil, err
	}
	entries, _ := document["mcp_servers"].(map[string]any)
	loaded := make([]codexMCPServer, 0, len(servers))
	for _, server := range servers {
		entry, _ := entries[server.Name].(map[string]any)
		settings := maps.Clone(entry)
		for _, field := range codexTransportFields {
			delete(settings, field)
		}
		server.Transport.Settings = settings
		loaded = append(loaded, server)
	}
	return loaded, nil
}

// tomlStrings matches every TOML string form, so that a # left over after
// removing them starts a comment. The first comment always survives: nothing
// before it can open a string.
var tomlStrings = regexp.MustCompile(`(?s)"""(?:\\.|[^\\])*?"{3,5}|'''.*?'{3,5}|"(?:\\.|[^"\\\n])*"|'[^'\n]*'`)

func hasTOMLComment(data []byte) bool {
	return bytes.Contains(tomlStrings.ReplaceAll(data, nil), []byte("#"))
}

// backupCodexConfig keeps comments before either Codex's remove/add or our
// own TOML rewrite can drop them.
func backupCodexConfig(out io.Writer) error {
	path, err := codexConfigPath()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading Codex config: %w", err)
	}
	if !hasTOMLComment(data) {
		return nil // nothing to lose, and an earlier copy may hold comments
	}
	backup := path + ".bak"
	if err := vscodeAtomicWrite(backup, data, filepath.Dir(backup)); err != nil {
		return fmt.Errorf("backing up Codex config: %w", err)
	}
	_, _ = fmt.Fprintf(out, "Copied %s to %s first, because rewriting it drops comments.\n", path, backup)
	return nil
}

// saveCodexConfig copies the config to a new private file beside it and returns
// the copy's path, or "" when there is no config yet. Each copy has its own
// name, so a later run can't overwrite one that a failed run left behind.
func saveCodexConfig() (string, error) {
	path, err := codexConfigPath()
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("reading Codex config: %w", err)
	}
	file, err := os.CreateTemp(filepath.Dir(path), "config.toml.pipelock-*")
	if err != nil {
		return "", fmt.Errorf("saving a copy of Codex config: %w", err)
	}
	_, err = file.Write(data)
	if err = errors.Join(err, file.Close()); err != nil {
		return "", fmt.Errorf("saving a copy of Codex config: %w", errors.Join(err, os.Remove(file.Name())))
	}
	return file.Name(), nil
}

// codexConfigMatches reports whether the config still has a saved copy's bytes.
func codexConfigMatches(saved string) bool {
	path, err := codexConfigPath()
	if err != nil || saved == "" {
		return false
	}
	before, savedErr := os.ReadFile(filepath.Clean(saved))
	now, err := os.ReadFile(filepath.Clean(path))
	return savedErr == nil && err == nil && bytes.Equal(before, now)
}

// removeSavedCodexConfig names a copy it can't delete, since it can hold
// credentials. The change itself already has its own result.
func removeSavedCodexConfig(out io.Writer, saved string) {
	if saved == "" {
		return
	}
	if err := os.Remove(saved); err != nil && !errors.Is(err, os.ErrNotExist) {
		_, _ = fmt.Fprintf(out, "warning: delete %s yourself: this copy of your Codex config can hold credentials, and removing it failed: %v\n", saved, err)
	}
}

func savedCodexConfigHint(saved string) string {
	if saved == "" {
		return ""
	}
	return "; the config from before this change is saved at " + saved
}

// persistCodexEntry completes the entry written by `codex mcp add`, which has
// no flag for environment names or for the other settings. The vendor config reference defines env_vars:
// https://developers.openai.com/codex/config-reference/#config-toml
// Reuse the installers' private atomic writer rather than passing values in
// argv. Unrelated TOML data is retained, but comments/formatting are normalized.
func persistCodexEntry(name string, transport codexMCPTransport) error {
	env, err := codexEnvKeys(transport)
	if err != nil {
		return err
	}
	if len(env) == 0 && len(transport.Settings) == 0 {
		return nil
	}
	path, document, err := readCodexConfig()
	if err != nil {
		return err
	}
	servers, ok := document["mcp_servers"].(map[string]any)
	if !ok {
		return errors.New("no mcp_servers table in Codex config after registration")
	}
	server, ok := servers[name].(map[string]any)
	if !ok {
		return fmt.Errorf("no server %q in Codex config after registration", name)
	}
	keys := make([]string, 0, len(env))
	for key := range env {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if len(keys) > 0 {
		delete(server, "env")
		server["env_vars"] = keys
	}
	maps.Copy(server, transport.Settings)
	if transport.URL == "" {
		for _, field := range codexHTTPSettings {
			delete(server, field)
		}
	}
	output, err := encodeCodexConfig(document)
	if err != nil {
		return err
	}
	return vscodeAtomicWrite(path, output, filepath.Dir(path))
}

// preflightCodexEnv verifies all value-bearing prerequisites before mutation.
func preflightCodexEnv(transport codexMCPTransport) error {
	if err := validateCodexEnv(transport); err != nil {
		return err
	}
	if len(transport.Env)+len(transport.EnvVars)+len(transport.Settings) > 0 {
		_, document, err := readCodexConfig()
		if err != nil {
			return err
		}
		_, err = encodeCodexConfig(document)
		return err
	}
	return nil
}

// validateCodexForwarding joins the runtime's policy without copying its lists.
func validateCodexForwarding(keys map[string]string) error {
	for key := range keys {
		if mcp.IsDangerousEnvKey(key) {
			return fmt.Errorf("environment variable %q is blocked by the MCP wrapper because it can inject code or redirect child traffic; remove it from the server environment before installing", key)
		}
	}
	return nil
}
