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
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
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

// codexConfigPath follows Codex: CODEX_HOME may be relative or a link.
func codexConfigPath() (string, error) {
	home := os.Getenv("CODEX_HOME")
	if home == "" {
		userHome, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("finding Codex home: %w", err)
		}
		home = filepath.Join(userHome, ".codex")
	}
	home, err := filepath.EvalSymlinks(home)
	if err != nil {
		return "", fmt.Errorf("finding Codex home: %w", err)
	}
	home, err = filepath.Abs(home)
	if err != nil {
		return "", fmt.Errorf("finding Codex home: %w", err)
	}
	return filepath.Join(home, "config.toml"), nil
}

// codexConfig is the user's config.toml, with server entries edited in place.
type codexConfig struct {
	path     string
	data     []byte
	document map[string]any
	changed  bool
	backup   bool
}

// readCodexConfig returns an empty config when there is no file: any servers
// Codex listed then come from somewhere this installer doesn't edit.
func readCodexConfig() (*codexConfig, error) {
	path, err := codexConfigPath()
	if errors.Is(err, os.ErrNotExist) {
		return &codexConfig{}, nil
	}
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if errors.Is(err, os.ErrNotExist) {
		return &codexConfig{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading Codex config: %w", err)
	}
	// Codex writes through a symlinked config.toml; replacing the link with a
	// regular file would detach it from the operator's managed copy.
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return nil, fmt.Errorf("resolving Codex config: %w", err)
	}
	config := &codexConfig{path: path, data: data}
	if _, err := toml.Decode(string(data), &config.document); err != nil {
		// TOML errors can quote a line containing credentials.
		return nil, errors.New("cannot parse Codex config; repair config.toml before retrying (parser details withheld to protect environment values)")
	}
	// A quoted '#' survives normalization. Never replace the commented
	// backup just because a value in our own output contains one.
	if bytes.Contains(data, []byte("#")) {
		normalized, err := encodeCodexConfig(config.document)
		config.backup = err != nil || !bytes.Equal(data, normalized)
	}
	return config, nil
}

func (c *codexConfig) server(name string) map[string]any {
	servers, _ := c.document["mcp_servers"].(map[string]any)
	server, _ := servers[name].(map[string]any)
	return server
}

// codexURLOnlySettings are the entry settings for a remote server's own sign-in
// and headers. Codex refuses to load its whole config if any except scopes is on
// a server with a command, even an empty one.
var codexURLOnlySettings = []string{"auth", "oauth", "oauth_resource", "scopes", "bearer_token_env_var", "http_headers", "env_http_headers", "http_headers_helper"}

// unwritableReason says why an entry can't be edited in place, or "". listed is
// how Codex reported the server.
func (c *codexConfig) unwritableReason(name string, listed codexMCPTransport) string {
	server := c.server(name)
	if server == nil {
		return "not in your config.toml, so its settings come from somewhere else, such as a project's .codex/config.toml; change it there"
	}
	var args []string
	items, _ := server["args"].([]any)
	for _, item := range items {
		arg, _ := item.(string)
		args = append(args, arg)
	}
	command, _ := server["command"].(string)
	url, _ := server["url"].(string)
	// Decode both local env_vars forms with the same rules as the CLI list.
	raw, err := json.Marshal(map[string]any{"env": server["env"], "env_vars": server["env_vars"]})
	var local codexMCPTransport
	if command != listed.Command || url != listed.URL || !slices.Equal(args, listed.Args) ||
		err != nil || json.Unmarshal(raw, &local) != nil || local.EnvVarsNonLocal ||
		!maps.Equal(local.Env, listed.Env) || !slices.Equal(local.EnvVars, listed.EnvVars) {
		return "config.toml doesn't match what Codex lists for it; another Codex config file may override it, or it just changed"
	}
	for _, key := range codexURLOnlySettings {
		if _, ok := server[key]; ok && url != "" {
			return fmt.Sprintf("%s is part of its own sign-in or headers, which a wrapped server can't use; its MCP traffic isn't scanned", key)
		}
	}
	return ""
}

// replace changes how a server is reached and leaves the rest of its entry, such
// as tool limits and approval modes. Environment values become names.
func (c *codexConfig) replace(name string, transport codexMCPTransport) error {
	server := c.server(name)
	if _, ok := server["cwd"]; ok && transport.URL != "" {
		return errors.New("cwd is set, and Codex doesn't allow that on a URL server; remove it from config.toml first")
	}
	env, err := codexEnvKeys(transport)
	if err != nil {
		return err
	}
	for _, key := range []string{"url", "command", "args", "env", "env_vars"} {
		delete(server, key)
	}
	c.changed = true
	if transport.URL != "" {
		server["url"] = transport.URL
		return nil
	}
	server["command"] = transport.Command
	if len(transport.Args) > 0 {
		server["args"] = transport.Args
	}
	// The vendor config reference defines env_vars:
	// https://developers.openai.com/codex/config-reference/#config-toml
	if len(env) > 0 {
		server["env_vars"] = slices.Sorted(maps.Keys(env))
	}
	return nil
}

// save writes the changed file in one step, so a failure leaves the old one.
func (c *codexConfig) save(out io.Writer, dryRun bool) error {
	if !c.changed {
		return nil
	}
	output, err := encodeCodexConfig(c.document)
	if err != nil || dryRun {
		return err
	}
	// Both replacements are staged as temp files first. A detected edit, or a
	// failure to build the new config, leaves the live file and the previous
	// backup alone. The backup is published only once the new config is ready,
	// and only just before that config replaces the live file.
	var stagedBackup, stagedConfig, heldBackup string
	defer func() {
		if stagedBackup != "" {
			_ = os.Remove(stagedBackup)
		}
		if stagedConfig != "" {
			_ = os.Remove(stagedConfig)
		}
		if heldBackup != "" {
			_ = os.Remove(heldBackup)
		}
	}()
	if c.backup {
		stagedBackup, err = stageInstallerBackup(c.path, c.data)
		if err != nil {
			return err
		}
	}
	stagedConfig, err = stageCodexReplacement(filepath.Dir(c.path), output)
	if err != nil {
		return err
	}
	current, err := os.ReadFile(filepath.Clean(c.path))
	if err != nil {
		return fmt.Errorf("rechecking Codex config: %w", err)
	}
	if !bytes.Equal(current, c.data) {
		return errors.New("config.toml changed during setup; retry with the updated file")
	}
	backupPath := c.path + ".bak"
	if stagedBackup != "" {
		heldBackup, err = holdPreviousBackup(backupPath)
		if err != nil {
			return err
		}
		if err := os.Rename(stagedBackup, backupPath); err != nil {
			restoreHeldBackup(heldBackup, backupPath)
			heldBackup = ""
			return fmt.Errorf("placing backup %s: %w", backupPath, err)
		}
		stagedBackup = ""
	}
	if err := os.Rename(stagedConfig, c.path); err != nil {
		if stagedBackup == "" && c.backup {
			if heldBackup != "" {
				restoreHeldBackup(heldBackup, backupPath)
				heldBackup = ""
			} else {
				_ = os.Remove(backupPath)
			}
		}
		return fmt.Errorf("renaming to %s: %w", c.path, err)
	}
	stagedConfig = ""
	if c.backup {
		_, _ = fmt.Fprintf(out, "Saved your config with its comments as %s.bak\n", c.path)
	}
	return nil
}

// stageCodexReplacement writes the finished config to a private temp file in
// dir. The caller renames it onto the live path once the backup is in place.
func stageCodexReplacement(dir string, data []byte) (string, error) {
	tmp, err := os.CreateTemp(dir, "mcp-*.json.tmp")
	if err != nil {
		return "", fmt.Errorf("creating temp file: %w", err)
	}
	name := tmp.Name()
	cleanup := func() { _ = os.Remove(name) }
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return "", fmt.Errorf("writing temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return "", fmt.Errorf("closing temp file: %w", err)
	}
	if err := os.Chmod(name, 0o600); err != nil {
		cleanup()
		return "", fmt.Errorf("setting permissions: %w", err)
	}
	return name, nil
}

// holdPreviousBackup moves an existing regular backup aside so a failed update
// can put it back. A directory is left where it is: replacing it would hide
// the operator's unwritable backup path, and the install stops instead.
func holdPreviousBackup(path string) (string, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("placing backup %s: %w", path, err)
	}
	if info.IsDir() {
		return "", fmt.Errorf("placing backup %s: backup path is a directory", path)
	}
	held, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".held-*")
	if err != nil {
		return "", fmt.Errorf("placing backup %s: %w", path, err)
	}
	heldName := held.Name()
	if err := held.Close(); err != nil {
		_ = os.Remove(heldName)
		return "", fmt.Errorf("placing backup %s: %w", path, err)
	}
	if err := os.Rename(path, heldName); err != nil {
		_ = os.Remove(heldName)
		return "", fmt.Errorf("placing backup %s: %w", path, err)
	}
	return heldName, nil
}

// restoreHeldBackup puts a displaced backup back. On failure the displaced
// file is left in place rather than deleted.
func restoreHeldBackup(held, path string) {
	if held == "" {
		return
	}
	_ = os.Rename(held, path)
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
		return nil, errors.New("cannot rewrite Codex config without changing other settings; edit the server entry manually")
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

// validateCodexForwarding joins the runtime's policy without copying its lists.
func validateCodexForwarding(keys map[string]string) error {
	for key := range keys {
		if mcp.IsDangerousEnvKey(key) {
			return fmt.Errorf("environment variable %q is blocked by the MCP wrapper because it can inject code or redirect child traffic; remove it from the server environment before installing", key)
		}
	}
	return nil
}
