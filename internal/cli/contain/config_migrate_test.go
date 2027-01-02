// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/evidencewitness"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/signing"
	"gopkg.in/yaml.v3"
)

func TestMigratePipelockConfigForContain_RewritesHomePaths(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	home := t.TempDir()
	origLookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == containInstallOperatorUser {
			return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
		}
		return origLookup(name)
	}

	configDir := filepath.Join(home, ".config", "pipelock")
	mustWriteFile(t, filepath.Join(configDir, "license.token"), "pipelock_lic_v1_test\n")
	mustWriteFile(t, filepath.Join(home, ".pipelock", "ca.pem"), "CA\n")
	mustWriteFile(t, filepath.Join(home, ".pipelock", "ca-key.pem"), "KEY\n")
	mustWriteSigningKey(t, filepath.Join(home, ".pipelock", "agents", "pipelock-official", "id_ed25519"))
	mustWriteFile(t, filepath.Join(home, ".local", "share", "pipelock", "learn-salt"), "SALT\n")
	mustWriteFile(t, filepath.Join(configDir, "integrity", "manifest.json"), "{}\n")
	mustWriteFile(t, filepath.Join(configDir, "roster.json"), "{}\n")
	mustWriteFile(t, filepath.Join(configDir, "recorder", "existing.jsonl"), "{}\n")
	mustWriteFile(t, filepath.Join(home, ".local", "share", "pipelock", "captures", "local", "cap.jsonl"), "{}\n")
	mustWriteFile(t, filepath.Join(home, ".config", "pipelock", "baselines", "profile.json"), "{}\n")
	mustWriteFile(t, filepath.Join(home, ".pipelock", "contracts", "production", "active", "active.json"), "{}\n")

	data := []byte(`
mode: balanced
license_file: ` + filepath.Join(configDir, "license.token") + `
mcp_tool_policy:
  redirect_profiles:
    fetch-proxy:
      exec: ["` + filepath.Join(home, ".local", "bin", "pipelock") + `", "internal-redirect", "fetch-proxy"]
logging:
  output: file
  file: ` + filepath.Join(home, ".local", "share", "pipelock", "audit.log") + `
flight_recorder:
  enabled: true
  dir: ` + filepath.Join(configDir, "recorder") + `
  signing_key_path: ` + filepath.Join(home, ".pipelock", "agents", "pipelock-official", "id_ed25519") + `
learn:
  enabled: true
  capture_dir: ` + filepath.Join(home, ".local", "share", "pipelock", "captures", "local") + `
  privacy:
    salt_source: file:` + filepath.Join(home, ".local", "share", "pipelock", "learn-salt") + `
mcp_binary_integrity:
  enabled: true
  manifest_path: ` + filepath.Join(configDir, "integrity", "manifest.json") + `
behavioral_baseline:
  enabled: true
  profile_dir: ` + filepath.Join(configDir, "baselines") + `
tls_interception:
  enabled: true
learn_lock:
  enabled: true
  store_dir: ` + filepath.Join(home, ".pipelock", "contracts", "production", "active") + `
  roster_path: ` + filepath.Join(configDir, "roster.json") + `
`)

	out, artifacts, err := migratePipelockConfigForContain(env, filepath.Join(configDir, "pipelock.yaml"), data)
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	text := string(out)
	for _, forbidden := range []string{
		filepath.Join(home, ".config", "pipelock"),
		filepath.Join(home, ".pipelock"),
		filepath.Join(home, ".local", "share", "pipelock"),
		filepath.Join(home, ".local", "bin", "pipelock"),
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("migrated config still contains %s:\n%s", forbidden, text)
		}
	}
	for _, want := range []string{
		"license_file: " + filepath.Join(env.configDir, "license.token"),
		"ca_cert: " + filepath.Join(env.configDir, "tls", "ca.pem"),
		"ca_key: " + filepath.Join(env.configDir, "tls", "ca-key.pem"),
		"signing_key_path: " + filepath.Join(env.configDir, "keys", "flight-recorder-signing.key"),
		"salt_source: file:" + filepath.Join(env.configDir, "learn-privacy-salt"),
		"manifest_path: " + filepath.Join(env.configDir, "integrity", "manifest.json"),
		"roster_path: " + filepath.Join(env.configDir, "roster.json"),
		"file: " + filepath.Join(env.dataDir, "logs", "audit.log"),
		"dir: " + filepath.Join(env.dataDir, "recorder"),
		"capture_dir: " + filepath.Join(env.dataDir, "captures", "local"),
		"profile_dir: " + filepath.Join(env.dataDir, "baselines"),
		"store_dir: " + filepath.Join(env.dataDir, "contracts", "active"),
		env.pipelockTarget,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("migrated config missing %q:\n%s", want, text)
		}
	}
	for _, p := range []string{
		filepath.Join(env.configDir, "license.token"),
		filepath.Join(env.configDir, "tls", "ca.pem"),
		filepath.Join(env.configDir, "tls", "ca-key.pem"),
		filepath.Join(env.configDir, "keys", "flight-recorder-signing.key"),
		filepath.Join(env.configDir, "keys", "flight-recorder-signing.key.pub"),
		filepath.Join(env.configDir, "learn-privacy-salt"),
		filepath.Join(env.configDir, "integrity", "manifest.json"),
		filepath.Join(env.configDir, "roster.json"),
		env.recorderDir(),
		filepath.Join(env.dataDir, "captures", "local", "cap.jsonl"),
		filepath.Join(env.dataDir, "baselines", "profile.json"),
		filepath.Join(env.dataDir, "contracts", "active", "active.json"),
	} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected migrated artifact %s: %v", p, err)
		}
	}
	for _, p := range []string{
		filepath.Join(env.configDir, "learn-privacy-salt"),
		filepath.Join(env.configDir, "tls", "ca-key.pem"),
		filepath.Join(env.configDir, "keys", "flight-recorder-signing.key"),
	} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		if got := info.Mode().Perm(); got != modePinSecret {
			t.Fatalf("%s mode = %s, want %s", p, got, modePinSecret)
		}
	}
	assertContainFlightRecorderPublicKeySidecar(t, filepath.Join(env.configDir, "keys", "flight-recorder-signing.key"))
	assertFileContents(t, filepath.Join(configDir, "recorder", "existing.jsonl"), []byte("{}\n"))
	if entries, err := os.ReadDir(env.recorderDir()); err != nil || len(entries) != 0 {
		t.Fatalf("first managed recorder must start empty, got %v, %v", entries, err)
	}
	if len(artifacts) == 0 {
		t.Fatal("expected tracked migrated artifacts")
	}
}

func TestRecorderMigrationKeepsHistoriesSeparate(t *testing.T) {
	for _, dir := range []string{"recorder", "~/settings/recorder"} {
		t.Run(dir, func(t *testing.T) {
			env, _, out := newFakeEnv(t)
			home := t.TempDir()
			settings := filepath.Join(home, "settings")
			source := filepath.Join(settings, "recorder")
			managed := env.recorderDir()
			// Even if both recorders use the same file name, the existing
			// managed history must survive a retry with the original config.
			const shard = "session.receipt-v3.jsonl"
			mustWriteFile(t, filepath.Join(source, shard), "original\n")
			mustWriteFile(t, filepath.Join(source, "older", "previous.jsonl"), "earlier\n")
			mustWriteFile(t, filepath.Join(managed, shard), "managed\n")
			check := func(wantFiles int) {
				t.Helper()
				assertFileContents(t, filepath.Join(source, shard), []byte("original\n"))
				assertFileContents(t, filepath.Join(source, "older", "previous.jsonl"), []byte("earlier\n"))
				assertFileContents(t, filepath.Join(managed, shard), []byte("managed\n"))
				if entries, err := os.ReadDir(managed); err != nil || len(entries) != wantFiles {
					t.Fatalf("unexpected files in managed recorder: %v, %v", entries, err)
				}
			}
			ctx := &configMigrationContext{env: env, operatorHome: home, configDir: settings}
			root, err := parseSingleYAMLDocument([]byte("flight_recorder: {dir: " + dir + "}\n"))
			if err != nil {
				t.Fatal(err)
			}
			mapping := documentMapping(root)
			if err := migrateContainWritablePaths(ctx, mapping); err != nil {
				t.Fatal(err)
			}
			if got := scalarValue(getMappingPath(mapping, []string{"flight_recorder", "dir"})); got != managed {
				t.Fatalf("managed recorder = %q, want %q", got, managed)
			}
			printRecorderLocations(env)
			if !strings.Contains(out.String(), dir) || !strings.Contains(out.String(), "working directory") {
				t.Fatalf("missing original relative recorder setting: %s", out)
			}
			check(1)
			// A service may write a receipt before a later install step fails.
			late := filepath.Join(managed, "attempt.jsonl")
			mustWriteFile(t, late, "during install\n")
			if err := cleanupMigratedConfigArtifacts(env, ctx.artifacts); err != nil {
				t.Fatal(err)
			}
			assertFileContents(t, late, []byte("during install\n"))
			check(2)
		})
	}
}

const exampleStream = "11111111111111111111111111111111-0000000000000000.receipt-v3.jsonl"

func writeExampleStream(t *testing.T, dir string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "sdk", "conformance", "testdata", "v3", "g02-valid-signature", exampleStream))
	if err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(dir, exampleStream), string(b))
}

func TestRecorderMigrationPreservesFormat(t *testing.T) {
	for _, tc := range []struct {
		name, settings, destination, want string
		existingService, legacySource     bool
	}{
		{name: "omitted", want: "v3"},
		{name: "null", settings: "receipt_format: null", want: "v3"},
		{name: "blank", settings: "receipt_format: ''", want: "v3"},
		{name: "enabled", settings: "enabled: true", want: "v3"},
		{name: "disabled", settings: "enabled: false"},
		{name: "empty destination", destination: "empty", want: "v3"},
		{name: "legacy requested", settings: "receipt_format: legacy", want: "legacy"},
		{name: "v3 requested", settings: "receipt_format: v3", legacySource: true, want: "v3"},
		{name: "legacy source", legacySource: true},
		{name: "existing system service", existingService: true},
		{name: "existing legacy history", destination: "legacy"},
		{name: "existing v3 history", destination: "v3", legacySource: true},
		{name: "retry with original file", destination: "v3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, runner, _ := newFakeEnv(t)
			home := t.TempDir()
			dir := filepath.Join(home, "office files", "quarterly")
			if tc.legacySource {
				mustWriteFile(t, filepath.Join(dir, "evidence-00001.jsonl"), "{}\n")
			} else {
				writeExampleStream(t, dir)
			}
			switch tc.destination {
			case "empty":
				if err := os.MkdirAll(env.recorderDir(), 0o750); err != nil {
					t.Fatal(err)
				}
			case "v3":
				writeExampleStream(t, env.recorderDir())
			case "legacy":
				mustWriteFile(t, filepath.Join(env.recorderDir(), "evidence-00001.jsonl"), "previous\n")
			}
			if tc.existingService {
				runner.on(testSystemIdentityQuery, testSystemIdentity(env.proxyUserName, false), 0, nil)
			}
			for _, preview := range []bool{true, false} {
				if err := checkSystemProxyChange(t.Context(), env, installOpts{dryRun: preview}, true); err != nil {
					t.Fatal(err)
				}
				ctx := &configMigrationContext{env: env, operatorHome: home, configDir: home, preview: preview}
				doc, err := parseSingleYAMLDocument([]byte("flight_recorder:\n  dir: " + filepath.ToSlash(dir) + "\n  " + tc.settings + "\n"))
				if err != nil {
					t.Fatal(err)
				}
				root := documentMapping(doc)
				if err := migrateRecorderDir(ctx, root); err != nil {
					t.Fatal(err)
				}
				if got := scalarValue(getMappingPath(root, []string{"flight_recorder", "receipt_format"})); got != tc.want {
					t.Errorf("preview=%v: format = %q, want %q", preview, got, tc.want)
				}
				if preview && tc.destination == "" {
					if _, err := os.Stat(env.recorderDir()); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("preview changed the destination: %v", err)
					}
				}
			}
			if tc.destination != "v3" {
				if _, err := os.Lstat(filepath.Join(env.recorderDir(), exampleStream)); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("setup copied the original receipt: %v", err)
				}
			}
		})
	}
}

func TestRecorderMigrationUnreadableSource(t *testing.T) {
	home := t.TempDir()
	source := filepath.Join(home, "archive")
	if err := os.Mkdir(source, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(source, 0o700) }) // #nosec G302 -- restore access for TempDir cleanup.
	if _, err := os.ReadDir(source); err == nil {
		t.Skip("test account can read a directory with no permissions")
	} else if !errors.Is(err, os.ErrPermission) {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                string
		uid                 int
		preview, deferCheck bool
	}{
		{name: "operator preview", uid: 1000, preview: true, deferCheck: true},
		{name: "root preview", preview: true},
		{name: "root install"},
		{name: "operator outside preview", uid: 1000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _, out := newFakeEnv(t)
			env.newSystemService = true
			env.euid = func() int { return tc.uid }
			ctx := &configMigrationContext{env: env, operatorHome: home, configDir: home, preview: tc.preview}
			doc, err := parseSingleYAMLDocument([]byte("flight_recorder:\n  dir: archive\n"))
			if err != nil {
				t.Fatal(err)
			}
			err = migrateRecorderDir(ctx, documentMapping(doc))
			if tc.deferCheck {
				if err != nil || !strings.Contains(out.String(), "[DEFERRED] Cannot check the receipt format") {
					t.Fatalf("expected deferred receipt check, got %v, %q", err, out)
				}
			} else if !errors.Is(err, os.ErrPermission) || strings.Contains(out.String(), "[DEFERRED]") {
				t.Fatalf("expected permission failure, got %v, %q", err, out)
			}
			if _, err := os.Lstat(env.recorderDir()); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected destination to remain absent, got %v", err)
			}
		})
	}
}

func TestRecorderMigrationUnclearFormat(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	env.newSystemService = true
	home := t.TempDir()
	source := filepath.Join(home, "archive")
	mustWriteFile(t, filepath.Join(source, exampleStream), "")
	ctx := &configMigrationContext{env: env, operatorHome: home, configDir: home}
	for _, preview := range []bool{true, false} {
		ctx.preview = preview
		for _, explicit := range []bool{false, true} {
			settings := "flight_recorder:\n  dir: archive\n"
			if explicit {
				settings += "  receipt_format: legacy\n"
			}
			doc, err := parseSingleYAMLDocument([]byte(settings))
			if err != nil {
				t.Fatal(err)
			}
			err = migrateRecorderDir(ctx, documentMapping(doc))
			if explicit {
				if err != nil {
					t.Fatal(err)
				}
				continue
			}
			if err == nil || !strings.Contains(err.Error(), "flight_recorder.receipt_format") {
				t.Fatalf("preview=%v: expected a format choice, got %v", preview, err)
			}
			if _, err := os.Lstat(env.recorderDir()); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("set up a recorder despite the unresolved format: %v", err)
			}
		}
	}
}

func TestRecorderMigrationChecksDirectories(t *testing.T) {
	for _, side := range []string{"source", "destination", "linked source parent"} {
		t.Run(side, func(t *testing.T) {
			env, _, _ := newFakeEnv(t)
			home := t.TempDir()
			ctx := &configMigrationContext{env: env, operatorHome: home, configDir: home}
			path := filepath.Join(home, "settings", "receipts")
			want := "not a directory"
			switch side {
			case "destination":
				path = env.recorderDir()
			case "linked source parent":
				target := t.TempDir()
				if err := os.Symlink(target, filepath.Join(home, "settings")); err != nil {
					t.Skipf("symlink unavailable: %v", err)
				}
				path = filepath.Join(target, "receipts", "prior.jsonl")
				want = "symlink component"
			}
			mustWriteFile(t, path, "regular file\n")
			doc, err := parseSingleYAMLDocument([]byte("flight_recorder: {dir: settings/receipts}\n"))
			if err != nil {
				t.Fatal(err)
			}
			err = migrateContainWritablePaths(ctx, documentMapping(doc))
			if err == nil || !strings.Contains(err.Error(), "flight_recorder.dir") || !strings.Contains(err.Error(), want) {
				t.Fatalf("expected invalid %s directory diagnostic, got %v", side, err)
			}
			if len(ctx.artifacts) != 0 {
				t.Fatalf("unexpected migration artifacts: %v", ctx.artifacts)
			}
			assertFileContents(t, path, []byte("regular file\n"))
		})
	}
}

func TestMigratePipelockConfigForContain_EmptyMappingSeparatesObservability(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	home := t.TempDir()
	origLookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == containInstallOperatorUser {
			return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
		}
		return origLookup(name)
	}
	out, artifacts, err := migratePipelockConfigForContain(env, filepath.Join(home, ".config", "pipelock", "pipelock.yaml"), []byte("{}\n"))
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if len(artifacts) != 0 {
		t.Fatalf("expected no artifacts, got %+v", artifacts)
	}
	var cfg map[string]any
	if err := yaml.Unmarshal(out, &cfg); err != nil {
		t.Fatalf("decode migrated config: %v", err)
	}
	if got := cfg["metrics_listen"]; got != containMetricsListen {
		t.Fatalf("metrics_listen = %v, want %q", got, containMetricsListen)
	}
}

func TestMigratePipelockConfigForContain_PreservesExplicitMetricsListener(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	home := t.TempDir()
	origLookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == containInstallOperatorUser {
			return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
		}
		return origLookup(name)
	}
	out, _, err := migratePipelockConfigForContain(env, filepath.Join(home, "pipelock.yaml"), []byte("metrics_listen: 127.0.0.1:9191\n"))
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if !strings.Contains(string(out), "127.0.0.1:9191") {
		t.Fatalf("explicit metrics listener changed: %s", out)
	}
}

func TestMigratePipelockConfigForContain_PreservesApprovedMetricsExposure(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	home := t.TempDir()
	origLookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == containInstallOperatorUser {
			return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
		}
		return origLookup(name)
	}
	configBody := []byte("metrics_listen: 192.0.2.20:9191\ncontainment:\n  metrics_exposure:\n    allow_full_metrics: true\n    allowed_source_cidrs: [192.0.2.42/32]\n    owner: observability\n    reason: Prometheus scrape\n    expires_at: " + farFutureExpiry() + "\n")
	out, _, err := migratePipelockConfigForContain(env, filepath.Join(home, "pipelock.yaml"), configBody)
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	for _, want := range []string{"192.0.2.20:9191", "metrics_exposure", "192.0.2.42/32", "observability"} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("migrated config missing %q:\n%s", want, out)
		}
	}
}

func TestMigratePipelockConfigForContain_AcceptsNullMetricsExposure(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "omitted", body: "containment: {}\n"},
		{name: "null", body: "containment:\n  metrics_exposure: null\n"},
		{name: "blank", body: "containment:\n  metrics_exposure:\n"},
		{name: "tilde", body: "containment:\n  metrics_exposure: ~\n"},
		{name: "uppercase null", body: "containment:\n  metrics_exposure: NULL\n"},
		{name: "null containment", body: "containment: null\n"},
		{name: "blank containment", body: "containment:\n"},
		{name: "aliased null containment", body: "agents: &absent null\ncontainment: *absent\n"},
		{name: "aliased null metrics policy", body: "containment:\n  loopback_services: &absent null\n  metrics_exposure: *absent\n"},
		{name: "aliased null loopback services", body: "containment:\n  metrics_exposure: &absent null\n  loopback_services: *absent\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original, err := config.LoadBytes([]byte(tc.body))
			if err != nil {
				t.Fatalf("runtime config rejects fixture: %v", err)
			}
			if original.Containment.MetricsExposure != nil {
				t.Fatal("fixture unexpectedly authorizes metrics exposure")
			}
			env, _, _ := newFakeEnv(t)
			home := t.TempDir()
			origLookup := env.lookupUser
			env.lookupUser = func(name string) (*user.User, error) {
				if name == containInstallOperatorUser {
					return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
				}
				return origLookup(name)
			}
			out, artifacts, err := migratePipelockConfigForContain(env, filepath.Join(home, "pipelock.yaml"), []byte(tc.body))
			if err != nil {
				t.Fatalf("migrate runtime-valid config: %v", err)
			}
			if len(artifacts) != 0 {
				t.Fatalf("unexpected migrated artifacts: %+v", artifacts)
			}
			loaded, err := config.LoadBytes(out)
			if err != nil {
				t.Fatalf("load migrated config: %v", err)
			}
			if loaded.MetricsListen != containMetricsListen || loaded.Containment.MetricsExposure != nil {
				t.Fatalf("migration changed metrics authority: listen=%q policy=%+v", loaded.MetricsListen, loaded.Containment.MetricsExposure)
			}
			if _, err := containServiceReadOnlyPaths(out, env.proxyPort); err != nil {
				t.Fatalf("validate migrated service config: %v", err)
			}
			if _, _, err := migratePipelockConfigForContain(env, filepath.Join(home, "pipelock.yaml"), []byte("metrics_listen: 192.0.2.20:9191\n"+tc.body)); err == nil {
				t.Fatal("missing metrics policy authorized a non-loopback listener")
			}
		})
	}
}

func TestMigratePipelockConfigForContain_RejectsNonMappingContainmentPolicies(t *testing.T) {
	const metricsPolicyTypeError = "containment.metrics_exposure must be a mapping"
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{name: "quoted null policy", body: "containment:\n  metrics_exposure: \"null\"\n", want: metricsPolicyTypeError},
		{name: "empty string policy", body: "containment:\n  metrics_exposure: \"\"\n", want: metricsPolicyTypeError},
		{name: "boolean policy", body: "containment:\n  metrics_exposure: false\n", want: metricsPolicyTypeError},
		{name: "sequence policy", body: "containment:\n  metrics_exposure: []\n", want: metricsPolicyTypeError},
		{name: "quoted null containment", body: "containment: \"null\"\n", want: "containment must be a mapping"},
		{name: "sequence containment", body: "containment: []\n", want: "containment must be a mapping"},
		{name: "quoted null containment alias", body: "agents: &not_null \"null\"\ncontainment: *not_null\n", want: "containment must be a mapping"},
		{name: "quoted null metrics alias", body: "containment:\n  loopback_services: &not_null \"null\"\n  metrics_exposure: *not_null\n", want: metricsPolicyTypeError},
		{name: "recursive metrics alias", body: "containment: &self\n  metrics_exposure: *self\n", want: metricsPolicyTypeError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _, _ := newFakeEnv(t)
			home := t.TempDir()
			origLookup := env.lookupUser
			env.lookupUser = func(name string) (*user.User, error) {
				if name == containInstallOperatorUser {
					return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
				}
				return origLookup(name)
			}
			_, _, err := migratePipelockConfigForContain(env, filepath.Join(home, "pipelock.yaml"), []byte(tc.body))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("migrate error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestMigratePipelockConfigForContain_RequiresExplicitListenerForMetricsExposure(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	home := t.TempDir()
	origLookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == containInstallOperatorUser {
			return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
		}
		return origLookup(name)
	}
	configBody := []byte("containment:\n  metrics_exposure:\n    allow_full_metrics: true\n    allowed_source_cidrs: [192.0.2.42/32]\n    owner: observability\n    reason: Prometheus scrape\n    expires_at: " + farFutureExpiry() + "\n")
	_, _, err := migratePipelockConfigForContain(env, filepath.Join(home, "pipelock.yaml"), configBody)
	if err == nil || !strings.Contains(err.Error(), "requires an explicit non-loopback metrics_listen") {
		t.Fatalf("migrate error = %v, want explicit-listener remediation", err)
	}
	if strings.Contains(err.Error(), "collides") {
		t.Fatalf("migrate error misreported a proxy-port collision: %v", err)
	}
}

func TestMigratePipelockConfigForContain_RejectsAgentReachableMetricsListener(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	home := t.TempDir()
	origLookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == containInstallOperatorUser {
			return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
		}
		return origLookup(name)
	}
	for _, listen := range []string{"127.0.0.1", "0.0.0.0:9191", "[::]:9191", "localhost:9191", "127.0.0.1:8888", "127.0.0.1:-1", "127.0.0.1:0", "127.0.0.1:65536"} {
		t.Run(listen, func(t *testing.T) {
			_, _, err := migratePipelockConfigForContain(env, filepath.Join(home, "pipelock.yaml"), []byte("metrics_listen: \""+listen+"\"\n"))
			if err == nil || !strings.Contains(err.Error(), "unsafe for containment") {
				t.Fatalf("migrate error = %v, want containment refusal", err)
			}
		})
	}
}

func TestMigratePipelockConfigForContain_NarrowsFileSentryHomeVisibility(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	home := "/home/operator"
	origLookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == containInstallOperatorUser {
			return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
		}
		return origLookup(name)
	}
	sourceDir := filepath.Join(home, "config")
	out, _, err := migratePipelockConfigForContain(env, filepath.Join(sourceDir, "pipelock.yaml"), []byte("file_sentry:\n  enabled: true\n  watch_paths:\n    - ../project\n    - path: /tmp/outside-home\n      required: true\n"))
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	wantHome := filepath.Join(home, "project")
	if !strings.Contains(string(out), wantHome) {
		t.Fatalf("relative watch path was not made absolute: %s", out)
	}
	paths, err := containServiceReadOnlyPaths(out, env.proxyPort)
	if err != nil {
		t.Fatalf("containServiceReadOnlyPaths: %v", err)
	}
	wantTmp := "/tmp/outside-home"
	if len(paths) != 2 || paths[0] != wantHome || paths[1] != wantTmp {
		t.Fatalf("service read-only paths = %#v, want [%q %q]", paths, wantHome, wantTmp)
	}
}

func TestContainServiceReadOnlyPaths_ValidationAndFiltering(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{name: "invalid yaml", body: ":\n", want: "parse pipelock config"},
		{name: "non mapping", body: "- item\n", want: "YAML mapping"},
		{name: "missing metrics", body: "mode: balanced\n", want: "dedicated loopback port"},
		{name: "unsafe metrics", body: "metrics_listen: 0.0.0.0:9091\n", want: "unsafe for containment"},
		{name: "relative path", body: "metrics_listen: 127.0.0.1:9091\nfile_sentry:\n  enabled: true\n  watch_paths: [relative]\n", want: "must be absolute"},
		{name: "unsafe bind path", body: "metrics_listen: 127.0.0.1:9091\nfile_sentry:\n  enabled: true\n  watch_paths: [\"/tmp/bad:path\"]\n", want: "cannot be represented safely"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := containServiceReadOnlyPaths([]byte(tc.body), 8888); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("containServiceReadOnlyPaths error = %v, want %q", err, tc.want)
			}
		})
	}

	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "disabled", body: "metrics_listen: 127.0.0.1:9091\nfile_sentry:\n  enabled: false\n"},
		{name: "non sequence", body: "metrics_listen: 127.0.0.1:9091\nfile_sentry:\n  enabled: true\n  watch_paths: invalid\n"},
		{name: "unhidden and blank", body: "metrics_listen: 127.0.0.1:9091\nfile_sentry:\n  enabled: true\n  watch_paths: [\"\", /srv/project]\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			paths, err := containServiceReadOnlyPaths([]byte(tc.body), 8888)
			if err != nil || len(paths) != 0 {
				t.Fatalf("containServiceReadOnlyPaths paths=%v error=%v, want empty nil", paths, err)
			}
		})
	}
}

func TestMigrateFileSentryWatchPaths_EdgeCases(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	source := filepath.Join(t.TempDir(), "pipelock.yaml")
	for _, tc := range []struct {
		name    string
		body    string
		wantErr bool
	}{
		{name: "non sequence", body: "file_sentry:\n  watch_paths: invalid\n"},
		{name: "blank items", body: "file_sentry:\n  watch_paths: [\"\", {}]\n"},
		{name: "unsafe path", body: "file_sentry:\n  watch_paths: [\"/tmp/bad:path\"]\n", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := migratePipelockConfigForContain(env, source, []byte(tc.body))
			if (err != nil) != tc.wantErr {
				t.Fatalf("migrate error = %v, wantErr=%v", err, tc.wantErr)
			}
		})
	}
}

func TestMigratePipelockConfigForContainRejectsInvalidDocuments(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	tests := []struct {
		name string
		body string
		want string
	}{
		{name: "invalid yaml", body: ":\n", want: "parse pipelock config"},
		{name: "multi document", body: "{}\n---\n{}\n", want: "single YAML document"},
		{name: "non mapping", body: "[]\n", want: "YAML mapping"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := migratePipelockConfigForContain(env, filepath.Join(t.TempDir(), "pipelock.yaml"), []byte(tc.body))
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err: %v, want %q", err, tc.want)
			}
		})
	}
}

func TestMigratePipelockConfigForContain_RejectsSymlinkSource(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	home := t.TempDir()
	origLookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == containInstallOperatorUser {
			return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
		}
		return origLookup(name)
	}
	configDir := filepath.Join(home, ".config", "pipelock")
	if err := os.MkdirAll(configDir, 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	target := filepath.Join(configDir, "real.token")
	mustWriteFile(t, target, "token\n")
	link := filepath.Join(configDir, "license.token")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	_, _, err := migratePipelockConfigForContain(env, filepath.Join(configDir, "pipelock.yaml"), []byte("license_file: "+link+"\n"))
	if err == nil {
		t.Fatal("expected symlink rejection")
	}
	if !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("err: %v", err)
	}
}

func TestMigratePipelockConfigForContain_RejectsSymlinkParent(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	home := t.TempDir()
	origLookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == containInstallOperatorUser {
			return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
		}
		return origLookup(name)
	}
	realConfigDir := filepath.Join(home, "real-config")
	mustWriteFile(t, filepath.Join(realConfigDir, "license.token"), "token\n")
	if err := os.Symlink(realConfigDir, filepath.Join(home, ".config")); err != nil {
		t.Fatalf("symlink parent: %v", err)
	}
	linkPath := filepath.Join(home, ".config", "license.token")
	_, _, err := migratePipelockConfigForContain(env, filepath.Join(home, "pipelock.yaml"), []byte("license_file: "+linkPath+"\n"))
	if err == nil {
		t.Fatal("expected symlink parent rejection")
	}
	if !strings.Contains(err.Error(), "symlink component") {
		t.Fatalf("err: %v", err)
	}
}

func TestMigratePipelockConfigForContain_GeneratesMissingFlightRecorderKey(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	home := t.TempDir()
	origLookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == containInstallOperatorUser {
			return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
		}
		return origLookup(name)
	}
	configDir := filepath.Join(home, ".config", "pipelock")
	if err := os.MkdirAll(configDir, 0o750); err != nil {
		t.Fatalf("mkdir config: %v", err)
	}
	missingKey := filepath.Join(home, ".pipelock", "agents", "pipelock-official", "id_ed25519")
	out, artifacts, err := migratePipelockConfigForContain(env, filepath.Join(configDir, "pipelock.yaml"), []byte(`
flight_recorder:
  signing_key_path: "`+missingKey+`"
`))
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	dest := filepath.Join(env.configDir, "keys", "flight-recorder-signing.key")
	if !strings.Contains(string(out), dest) {
		t.Fatalf("rewritten config missing generated key path:\n%s", out)
	}
	if _, err := signing.LoadPrivateKeyFile(dest); err != nil {
		t.Fatalf("generated key invalid: %v", err)
	}
	if len(artifacts) == 0 {
		t.Fatal("expected generated key artifacts to be tracked")
	}
}

func TestEnsureFlightRecorderSigningKeyUsesExistingTarget(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	dest := filepath.Join(env.configDir, "keys", "flight-recorder-signing.key")
	mustWriteSigningKey(t, dest)
	before, err := os.ReadFile(filepath.Clean(dest))
	if err != nil {
		t.Fatalf("read existing key: %v", err)
	}
	ctx := &configMigrationContext{env: env}
	if err := ensureFlightRecorderSigningKey(ctx, dest); err != nil {
		t.Fatalf("ensure existing: %v", err)
	}
	changed := slices.DeleteFunc(slices.Clone(ctx.artifacts), func(a migratedConfigArtifact) bool { return a.unchanged })
	if len(changed) != 1 || changed[0].path != dest+".pub" {
		t.Fatalf("existing key should only add public sidecar artifact: %+v", ctx.artifacts)
	}
	after, err := os.ReadFile(filepath.Clean(dest))
	if err != nil {
		t.Fatalf("read reused key: %v", err)
	}
	if !bytesEqual(before, after) {
		t.Fatal("existing private key was changed")
	}
	info, err := os.Stat(dest)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if got := info.Mode().Perm(); got != modePinSecret {
		t.Fatalf("mode=%s want %s", got, modePinSecret)
	}
	assertContainFlightRecorderPublicKeySidecar(t, dest)

	ctx = &configMigrationContext{env: env}
	if err := ensureFlightRecorderSigningKey(ctx, dest); err != nil {
		t.Fatalf("ensure existing with sidecar: %v", err)
	}
	if slices.ContainsFunc(ctx.artifacts, func(a migratedConfigArtifact) bool { return !a.unchanged }) {
		t.Fatalf("idempotent existing key recorded as changed: %+v", ctx.artifacts)
	}
	// All three still need the proxy account as their owner.
	for _, path := range []string{filepath.Dir(dest), dest, dest + ".pub"} {
		if !slices.ContainsFunc(ctx.artifacts, func(a migratedConfigArtifact) bool { return a.path == path }) {
			t.Errorf("%s was not recorded: %+v", path, ctx.artifacts)
		}
	}
}

func TestEnsureFlightRecorderSigningKeyFailsWhenPublicSidecarCannotBeWritten(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	dest := filepath.Join(env.configDir, "keys", "flight-recorder-signing.key")
	mustWriteSigningKey(t, dest)
	if err := os.Mkdir(dest+".pub", 0o750); err != nil {
		t.Fatalf("mkdir pubkey blocker: %v", err)
	}

	err := ensureFlightRecorderSigningKey(&configMigrationContext{env: env}, dest)
	if err == nil {
		t.Fatal("expected public sidecar write failure")
	}
	if !strings.Contains(err.Error(), "write public signing key") {
		t.Fatalf("error = %v, want public signing key diagnostic", err)
	}
}

func TestWriteFlightRecorderPublicKeyForContainFailsOnInvalidPrivateKey(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	keyPath := filepath.Join(env.configDir, "keys", "bad.key")
	mustWriteFile(t, keyPath, "not a private key")

	err := writeFlightRecorderPublicKeyForContain(&configMigrationContext{env: env}, keyPath)
	if err == nil {
		t.Fatal("expected invalid private key error")
	}
	if !strings.Contains(err.Error(), "load signing key") {
		t.Fatalf("error = %v, want load signing key diagnostic", err)
	}
}

func TestEnsureFlightRecorderSigningKeyRejectsBadExistingTargets(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	ctx := &configMigrationContext{env: env}
	dirDest := filepath.Join(env.configDir, "keys", "as-dir")
	if err := os.MkdirAll(dirDest, 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := ensureFlightRecorderSigningKey(ctx, dirDest); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("dir err: %v", err)
	}
	badKey := filepath.Join(env.configDir, "keys", "bad.key")
	mustWriteFile(t, badKey, "not a key")
	if err := ensureFlightRecorderSigningKey(ctx, badKey); err == nil || !strings.Contains(err.Error(), "validate existing signing key") {
		t.Fatalf("bad key err: %v", err)
	}
	link := filepath.Join(env.configDir, "keys", "link.key")
	if err := os.Symlink(badKey, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if err := ensureFlightRecorderSigningKey(ctx, link); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlink err: %v", err)
	}
}

func TestCopyConfigDirCopiesNestedFiles(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	home := t.TempDir()
	src := filepath.Join(home, "rules")
	mustWriteFile(t, filepath.Join(src, "nested", "bundle.yaml"), "rules\n")
	ctx := &configMigrationContext{env: env, operatorHome: home}
	dest := filepath.Join(env.configDir, "rules")
	if err := copyConfigDir(ctx, src, dest); err != nil {
		t.Fatalf("copy dir: %v", err)
	}
	got, err := env.readFile(filepath.Join(dest, "nested", "bundle.yaml"))
	if err != nil {
		t.Fatalf("read copied: %v", err)
	}
	if string(got) != "rules\n" {
		t.Fatalf("copied content: %q", got)
	}
	if len(ctx.artifacts) == 0 {
		t.Fatal("expected copied artifacts to be tracked")
	}
}

func TestCopyConfigDirRejectsSymlinkChild(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	home := t.TempDir()
	src := filepath.Join(home, "rules")
	mustWriteFile(t, filepath.Join(src, "real.yaml"), "rules\n")
	if err := os.Symlink(filepath.Join(src, "real.yaml"), filepath.Join(src, "link.yaml")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	ctx := &configMigrationContext{env: env, operatorHome: home}
	err := copyConfigDir(ctx, src, filepath.Join(env.configDir, "rules"))
	if err == nil {
		t.Fatal("expected symlink child rejection")
	}
	if !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("err: %v", err)
	}
}

func TestCopyConfigDirRejectsFileChangedDuringMigration(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	home := t.TempDir()
	src := filepath.Join(home, "rules")
	filePath := filepath.Join(src, "bundle.yaml")
	otherPath := filepath.Join(src, "other.yaml")
	mustWriteFile(t, filePath, "rules\n")
	mustWriteFile(t, otherPath, "other\n")
	origLstat := env.lstat
	env.lstat = func(path string) (os.FileInfo, error) {
		if path == filePath {
			return origLstat(otherPath)
		}
		return origLstat(path)
	}
	ctx := &configMigrationContext{env: env, operatorHome: home}
	err := copyConfigDir(ctx, src, filepath.Join(env.configDir, "rules"))
	if err == nil {
		t.Fatal("expected changed-file rejection")
	}
	if !strings.Contains(err.Error(), "changed during migration") {
		t.Fatalf("err: %v", err)
	}
}

func TestEnsureMigratedDirRejectsSymlinkTarget(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	root := t.TempDir()
	target := filepath.Join(root, "real")
	if err := os.MkdirAll(target, 0o750); err != nil {
		t.Fatalf("mkdir target: %v", err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	ctx := &configMigrationContext{env: env}
	err := ensureMigratedDir(ctx, link, modeDirPrivate)
	if err == nil {
		t.Fatal("expected symlink target rejection")
	}
	if !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("err: %v", err)
	}
}

func TestEnsureMigratedDirRejectsSymlinkParent(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	root := t.TempDir()
	realParent := filepath.Join(root, "real-parent")
	if err := os.MkdirAll(realParent, 0o750); err != nil {
		t.Fatalf("mkdir parent: %v", err)
	}
	linkParent := filepath.Join(root, "link-parent")
	if err := os.Symlink(realParent, linkParent); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	existing := filepath.Join(realParent, "existing")
	if err := os.Mkdir(existing, 0o750); err != nil {
		t.Fatal(err)
	}
	ctx := &configMigrationContext{env: env}
	for _, name := range []string{"missing", "existing"} {
		err := ensureMigratedDir(ctx, filepath.Join(linkParent, name), modeDirPrivate)
		if err == nil || !strings.Contains(err.Error(), "symlink parent") {
			t.Errorf("%s child: expected symlink parent rejection, got %v", name, err)
		}
	}
}

func TestCleanupMigratedConfigArtifactsRestoresFilesAndKeepsNonEmptyDirs(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	root := t.TempDir()
	filePath := filepath.Join(root, "migrated-token")
	if err := os.WriteFile(filePath, []byte("new"), 0o600); err != nil {
		t.Fatalf("write current: %v", err)
	}
	if err := os.WriteFile(filePath+".bak", []byte("old"), 0o600); err != nil {
		t.Fatalf("write backup: %v", err)
	}
	nonEmptyDir := filepath.Join(root, "dir")
	if err := os.MkdirAll(nonEmptyDir, 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(nonEmptyDir, "kept"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write child: %v", err)
	}

	err := cleanupMigratedConfigArtifacts(env, []migratedConfigArtifact{
		{path: filePath},
		{path: nonEmptyDir, dir: true},
	})
	if err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	got, err := env.readFile(filePath)
	if err != nil {
		t.Fatalf("read restored: %v", err)
	}
	if string(got) != "old" {
		t.Fatalf("restored file: got %q, want old", got)
	}
	if _, err := os.Stat(nonEmptyDir); err != nil {
		t.Fatalf("non-empty dir should remain: %v", err)
	}
}

func TestIsDirectoryNotEmpty(t *testing.T) {
	if isDirectoryNotEmpty(nil) {
		t.Fatal("nil must not report directory-not-empty")
	}
	if isDirectoryNotEmpty(os.ErrInvalid) {
		t.Fatal("unrelated errors must not report directory-not-empty")
	}
	if !isDirectoryNotEmpty(&os.PathError{Op: "remove", Path: "/tmp/x", Err: stringError("directory not empty")}) {
		t.Fatal("expected directory-not-empty message to match")
	}
}

func TestResolveMigratablePathVariants(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	home := t.TempDir()
	ctx := &configMigrationContext{
		env:          env,
		configDir:    filepath.Join(home, ".config", "pipelock"),
		operatorHome: home,
	}
	tests := []struct {
		name string
		raw  string
		ok   bool
		want string
	}{
		{name: "tilde home", raw: "~", ok: true, want: home},
		{name: "tilde child", raw: "~/token", ok: true, want: filepath.Join(home, "token")},
		{name: "relative config", raw: "license.token", ok: true, want: filepath.Join(ctx.configDir, "license.token")},
		{name: "outside", raw: "/etc/passwd", ok: false, want: "/etc/passwd"},
		{name: "unsupported user tilde", raw: "~other/token", ok: false},
		{name: "empty", raw: "  ", ok: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ctx.resolveMigratablePath(tc.raw)
			if ok != tc.ok {
				t.Fatalf("ok=%v want %v (path %q)", ok, tc.ok, got)
			}
			if tc.want != "" && got != filepath.Clean(tc.want) {
				t.Fatalf("path=%q want %q", got, filepath.Clean(tc.want))
			}
		})
	}
	ctx.operatorHome = ""
	if _, ok := ctx.resolveMigratablePath("~/token"); ok {
		t.Fatal("expected no migration when operator home is empty")
	}
}

func TestOperatorHomeDirErrors(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	env.operatorUser = ""
	if _, err := operatorHomeDir(env); err == nil || !strings.Contains(err.Error(), "operator user not set") {
		t.Fatalf("empty operator err: %v", err)
	}
	env.operatorUser = containInstallOperatorUser
	env.lookupUser = func(string) (*user.User, error) {
		return nil, user.UnknownUserError("missing")
	}
	if _, err := operatorHomeDir(env); err == nil {
		t.Fatal("expected lookup error")
	}
}

func TestCopyConfigFileRejectsBadSources(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	home := t.TempDir()
	ctx := &configMigrationContext{env: env, operatorHome: home}
	missing := filepath.Join(home, "missing.token")
	if err := copyConfigFile(ctx, missing, filepath.Join(env.configDir, "missing.token"), modeConfigSecret); err == nil || !strings.Contains(err.Error(), "stat source") {
		t.Fatalf("missing err: %v", err)
	}
	dirSrc := filepath.Join(home, "dir-source")
	if err := os.MkdirAll(dirSrc, 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := copyConfigFile(ctx, dirSrc, filepath.Join(env.configDir, "dir-source"), modeConfigSecret); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("dir err: %v", err)
	}
	fileSrc := filepath.Join(home, "token")
	mustWriteFile(t, fileSrc, "token")
	env.readFile = func(string) ([]byte, error) {
		return nil, stringError("read denied")
	}
	if _, err := backupAndWriteIfChanged(env, filepath.Join(env.configDir, "token"), []byte("token"), modeConfigSecret); err == nil || !strings.Contains(err.Error(), "read existing") {
		t.Fatalf("read existing err: %v", err)
	}
}

func TestCopyConfigFileRejectsFileChangedDuringMigration(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	home := t.TempDir()
	filePath := filepath.Join(home, "license.token")
	otherPath := filepath.Join(home, "other.token")
	mustWriteFile(t, filePath, "token\n")
	mustWriteFile(t, otherPath, "other\n")
	origLstat := env.lstat
	calls := 0
	env.lstat = func(path string) (os.FileInfo, error) {
		if path == filePath {
			calls++
			if calls > 2 {
				return origLstat(otherPath)
			}
		}
		return origLstat(path)
	}
	ctx := &configMigrationContext{env: env, operatorHome: home}
	err := copyConfigFile(ctx, filePath, filepath.Join(env.configDir, "license.token"), modeConfigSecret)
	if err == nil {
		t.Fatal("expected changed-file rejection")
	}
	if !strings.Contains(err.Error(), "changed during migration") {
		t.Fatalf("err: %v", err)
	}
}

func TestSmallYAMLHelpers(t *testing.T) {
	root, err := parseSingleYAMLDocument([]byte("enabled: true\nname: old\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	mapping := documentMapping(root)
	if scalarValue(getMappingPath(mapping, []string{"missing"})) != "" {
		t.Fatal("missing scalar should be empty")
	}
	if !yamlBool(getMappingPath(mapping, []string{"enabled"})) {
		t.Fatal("enabled should parse true")
	}
	if yamlBool(nil) {
		t.Fatal("nil bool should be false")
	}
	setMappingScalar(mapping, "name", "new")
	setMappingScalar(mapping, "added", "value")
	out, err := encodeYAML(root)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	text := string(out)
	if !strings.Contains(text, "name: new") || !strings.Contains(text, "added: value") {
		t.Fatalf("encoded yaml missing updated fields:\n%s", text)
	}
}

type stringError string

func (e stringError) Error() string { return string(e) }

func TestMigratePipelockConfigForContain_SkipsIdenticalArtifactWrite(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	home := t.TempDir()
	origLookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == containInstallOperatorUser {
			return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
		}
		return origLookup(name)
	}
	src := filepath.Join(home, ".config", "pipelock", "license.token")
	dst := filepath.Join(env.configDir, "license.token")
	mustWriteFile(t, src, "same\n")
	mustWriteFile(t, dst, "same\n")

	_, artifacts, err := migratePipelockConfigForContain(env, filepath.Join(home, ".config", "pipelock", "pipelock.yaml"), []byte("license_file: "+src+"\n"))
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if slices.ContainsFunc(artifacts, func(a migratedConfigArtifact) bool { return !a.unchanged }) {
		t.Fatalf("identical migrated file recorded as changed: %#v", artifacts)
	}
	if err := cleanupMigratedConfigArtifacts(env, artifacts); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Clean(dst)); err != nil || string(data) != "same\n" {
		t.Fatalf("undo touched a file it did not change: %q, %v", data, err)
	}
	if _, err := os.Stat(dst + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("expected no backup for identical migrated file, stat err=%v", err)
	}
}

func TestMigratePipelockConfigForContain_GeneratesMissingFlightRecorderSigningKey(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	home := t.TempDir()
	origLookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == containInstallOperatorUser {
			return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
		}
		return origLookup(name)
	}

	configDir := filepath.Join(home, ".config", "pipelock")
	missingKey := filepath.Join(home, ".pipelock", "agents", "pipelock-official", "id_ed25519")
	data := []byte(`
flight_recorder:
  enabled: true
  signing_key_path: ` + missingKey + `
`)

	out, artifacts, err := migratePipelockConfigForContain(env, filepath.Join(configDir, "pipelock.yaml"), data)
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	dest := filepath.Join(env.configDir, "keys", "flight-recorder-signing.key")
	text := string(out)
	if strings.Contains(text, missingKey) {
		t.Fatalf("migrated config still references missing home key:\n%s", text)
	}
	if !strings.Contains(text, "signing_key_path: "+dest) {
		t.Fatalf("migrated config missing generated signing key path %q:\n%s", dest, text)
	}
	info, err := os.Stat(dest)
	if err != nil {
		t.Fatalf("stat generated key: %v", err)
	}
	if got := info.Mode().Perm(); got != modePinSecret {
		t.Fatalf("generated key mode = %s, want %s", got, modePinSecret)
	}
	if _, err := signing.LoadPrivateKeyFile(dest); err != nil {
		t.Fatalf("load generated key: %v", err)
	}
	assertContainFlightRecorderPublicKeySidecar(t, dest)
	if len(artifacts) == 0 {
		t.Fatal("expected generated key artifact to be tracked")
	}
}

// The service account can't read the operator's home, so a witness key left there
// would stop every witness while install still reported success.
func TestMigratePipelockConfigForContain_CopiesTheWitnessKey(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	home := t.TempDir()
	origLookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == containInstallOperatorUser {
			return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
		}
		return origLookup(name)
	}
	configDir := filepath.Join(home, ".config", "pipelock")
	signingKey := filepath.Join(configDir, "keys", "flight-recorder-signing.key")
	mustWriteSigningKey(t, signingKey)
	witnessKey := filepath.Join(configDir, "keys", "receipt-witness.key")
	if _, err := pqsig.GenerateKeyFile(witnessKey, evidencewitness.KeyPurpose); err != nil {
		t.Fatal(err)
	}
	data := []byte("flight_recorder:\n  enabled: true\n  signing_key_path: " + signingKey + "\n  witness_key_path: " + witnessKey + "\n")

	out, _, err := migratePipelockConfigForContain(env, filepath.Join(configDir, "pipelock.yaml"), data)
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	dest := filepath.Join(env.configDir, "keys", "receipt-witness.key")
	if !strings.Contains(string(out), "witness_key_path: "+dest) || strings.Contains(string(out), witnessKey) {
		t.Fatalf("migrated config:\n%s", out)
	}
	want, err := pqsig.LoadKeyFile(witnessKey, evidencewitness.KeyPurpose)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pqsig.LoadKeyFile(dest, evidencewitness.KeyPurpose)
	if err != nil {
		t.Fatalf("the service's copy: %v", err)
	}
	if !got.PublicKey().Equal(want.PublicKey()) {
		t.Error("the service got a different witness key")
	}

	if err := os.Remove(witnessKey); err != nil {
		t.Fatal(err)
	}
	if _, _, err := migratePipelockConfigForContain(env, filepath.Join(configDir, "pipelock.yaml"), data); err == nil || !strings.Contains(err.Error(), "witness_key_path") {
		t.Errorf("a missing witness key: %v", err)
	}

	// A damaged or wrong-purpose key must be refused before install reports success.
	for name, writeBad := range map[string]func(string){
		"damaged": func(p string) {
			if err := os.WriteFile(p, []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"wrong purpose": func(p string) {
			if _, err := pqsig.GenerateKeyFile(p, "coverage-cert-signing"); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			_ = os.Remove(witnessKey)
			writeBad(witnessKey)
			_, artifacts, err := migratePipelockConfigForContain(env, filepath.Join(configDir, "pipelock.yaml"), data)
			if err == nil || !strings.Contains(err.Error(), "witness_key_path") {
				t.Fatalf("bad witness key accepted: %v", err)
			}
			if cleanupErr := cleanupMigratedConfigArtifacts(env, artifacts); cleanupErr != nil {
				t.Fatalf("rollback migrated artifacts: %v", cleanupErr)
			}
			restored, err := pqsig.LoadKeyFile(dest, evidencewitness.KeyPurpose)
			if err != nil || !restored.PublicKey().Equal(want.PublicKey()) {
				t.Fatalf("rollback did not restore the prior valid witness key: err=%v", err)
			}
		})
	}
}

// A configured witness key outside the operator home is kept, not copied.
// Install still has to load that file for receipt-witness-signing. A relative
// path is the managed config directory, not the directory of the file being
// migrated.
func TestMigratePipelockConfigForContain_ValidatesRetainedWitnessKey(t *testing.T) {
	env, _, buf := newFakeEnv(t)
	home := t.TempDir()
	origLookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == containInstallOperatorUser {
			return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
		}
		return origLookup(name)
	}
	signingKey := filepath.Join(home, ".config", "pipelock", "keys", "flight-recorder-signing.key")
	mustWriteSigningKey(t, signingKey)
	sourceDir := t.TempDir()
	source := filepath.Join(sourceDir, "pipelock.yaml")

	configWith := func(witness string) []byte {
		return []byte("flight_recorder:\n  enabled: true\n  signing_key_path: " + signingKey + "\n  witness_key_path: " + witness + "\n")
	}
	migrate := func(t *testing.T, witness string) ([]byte, []migratedConfigArtifact, error) {
		t.Helper()
		buf.Reset()
		return migratePipelockConfigForContain(env, source, configWith(witness))
	}

	t.Run("healthy absolute", func(t *testing.T) {
		kept := filepath.Join(t.TempDir(), "receipt-witness.key")
		if _, err := pqsig.GenerateKeyFile(kept, evidencewitness.KeyPurpose); err != nil {
			t.Fatal(err)
		}
		before, err := os.ReadFile(filepath.Clean(kept))
		if err != nil {
			t.Fatal(err)
		}
		other := filepath.Join(env.configDir, "keys", "receipt-witness.key")
		if err := os.MkdirAll(filepath.Dir(other), 0o750); err != nil {
			t.Fatal(err)
		}
		if _, err := pqsig.GenerateKeyFile(other, evidencewitness.KeyPurpose); err != nil {
			t.Fatal(err)
		}
		otherBefore, err := os.ReadFile(filepath.Clean(other))
		if err != nil {
			t.Fatal(err)
		}
		out, _, err := migrate(t, kept)
		if err != nil {
			t.Fatalf("retained witness key: %v", err)
		}
		if !strings.Contains(string(out), "witness_key_path: "+kept) {
			t.Fatalf("config path changed:\n%s", out)
		}
		after, err := os.ReadFile(filepath.Clean(kept))
		if err != nil {
			t.Fatal(err)
		}
		if string(after) != string(before) {
			t.Fatal("retained witness key bytes changed")
		}
		otherAfter, err := os.ReadFile(filepath.Clean(other))
		if err != nil || string(otherAfter) != string(otherBefore) {
			t.Fatalf("managed witness key changed: err=%v", err)
		}
		if _, err := pqsig.LoadKeyFile(kept, evidencewitness.KeyPurpose); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("reinstall managed absolute", func(t *testing.T) {
		managed := filepath.Join(env.configDir, "keys", "receipt-witness.key")
		if err := os.MkdirAll(filepath.Dir(managed), 0o750); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(managed)
		if _, err := pqsig.GenerateKeyFile(managed, evidencewitness.KeyPurpose); err != nil {
			t.Fatal(err)
		}
		before, err := os.ReadFile(filepath.Clean(managed))
		if err != nil {
			t.Fatal(err)
		}
		out, _, err := migrate(t, managed)
		if err != nil {
			t.Fatalf("reinstall: %v", err)
		}
		if !strings.Contains(string(out), "witness_key_path: "+managed) {
			t.Fatalf("reinstall rewrote the path:\n%s", out)
		}
		after, err := os.ReadFile(filepath.Clean(managed))
		if err != nil || string(after) != string(before) {
			t.Fatalf("reinstall rewrote the key: err=%v", err)
		}
	})

	t.Run("relative uses the managed directory", func(t *testing.T) {
		rel := "keys/receipt-witness.key"
		managed := filepath.Join(env.configDir, rel)
		_ = os.Remove(managed)
		sourceKey := filepath.Join(sourceDir, rel)
		if err := os.MkdirAll(filepath.Dir(sourceKey), 0o750); err != nil {
			t.Fatal(err)
		}
		if _, err := pqsig.GenerateKeyFile(sourceKey, evidencewitness.KeyPurpose); err != nil {
			t.Fatal(err)
		}
		_, artifacts, err := migrate(t, rel)
		if err == nil || !strings.Contains(err.Error(), "witness_key_path") {
			t.Fatalf("source-relative witness key accepted: %v", err)
		}
		if cleanupErr := cleanupMigratedConfigArtifacts(env, artifacts); cleanupErr != nil {
			t.Fatal(cleanupErr)
		}
		if err := os.MkdirAll(filepath.Dir(managed), 0o750); err != nil {
			t.Fatal(err)
		}
		if _, err := pqsig.GenerateKeyFile(managed, evidencewitness.KeyPurpose); err != nil {
			t.Fatal(err)
		}
		out, _, err := migrate(t, rel)
		if err != nil {
			t.Fatalf("managed relative witness key: %v", err)
		}
		if !strings.Contains(string(out), "witness_key_path: "+managed) {
			t.Fatalf("relative path was not the managed file:\n%s", out)
		}
		if _, err := os.Stat(sourceKey); err != nil {
			t.Fatal(err)
		}
	})

	bad := filepath.Join(t.TempDir(), "receipt-witness.key")
	if _, err := pqsig.GenerateKeyFile(bad, evidencewitness.KeyPurpose); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		write func(t *testing.T)
	}{
		{name: "damaged", write: func(t *testing.T) {
			if err := os.WriteFile(bad, []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "wrong purpose", write: func(t *testing.T) {
			_ = os.Remove(bad)
			if _, err := pqsig.GenerateKeyFile(bad, "coverage-cert-signing"); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "missing", write: func(t *testing.T) {
			if err := os.Remove(bad); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "unreadable", write: func(t *testing.T) {
			_ = os.Remove(bad)
			if _, err := pqsig.GenerateKeyFile(bad, evidencewitness.KeyPurpose); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(bad, 0o644); err != nil { // #nosec G302 -- the key loader must reject a group-readable witness seed.
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signingDest := filepath.Join(env.configDir, "keys", "flight-recorder-signing.key")
			_ = os.Remove(signingDest)
			tc.write(t)
			before := ""
			if raw, err := os.ReadFile(filepath.Clean(bad)); err == nil {
				before = string(raw)
			}
			_, artifacts, err := migrate(t, bad)
			if err == nil || !strings.Contains(err.Error(), "witness_key_path") {
				t.Fatalf("retained witness key accepted: %v", err)
			}
			if cleanupErr := cleanupMigratedConfigArtifacts(env, artifacts); cleanupErr != nil {
				t.Fatalf("rollback: %v", cleanupErr)
			}
			if before != "" {
				after, readErr := os.ReadFile(filepath.Clean(bad))
				if readErr != nil || string(after) != before {
					t.Fatalf("retained file changed: err=%v", readErr)
				}
			}
			if _, statErr := os.Stat(signingDest); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("signing key left after rollback: %v", statErr)
			}
		})
	}

	t.Run("symlink", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink")
		}
		target := filepath.Join(t.TempDir(), "target.key")
		if _, err := pqsig.GenerateKeyFile(target, evidencewitness.KeyPurpose); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(t.TempDir(), "witness.key")
		if err := os.Symlink(target, link); err != nil {
			t.Skip("symlink: " + err.Error())
		}
		if _, _, err := migrate(t, link); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("symlink witness key: %v", err)
		}
	})

	t.Run("preview does not read", func(t *testing.T) {
		previewKey := filepath.Join(t.TempDir(), "witness.key")
		if err := os.WriteFile(previewKey, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		buf.Reset()
		out, err := previewContainWritablePaths(env, source, configWith(previewKey), true)
		if err != nil {
			t.Fatalf("preview: %v", err)
		}
		if !strings.Contains(string(out), previewKey) {
			t.Fatalf("preview rewrote the retained path:\n%s", out)
		}
		if !strings.Contains(buf.String(), "[INFO]") || strings.Contains(buf.String(), "{") {
			t.Fatalf("preview output:\n%s", buf.String())
		}
		rel := "keys/receipt-witness.key"
		managed := filepath.Join(env.configDir, rel)
		if err := os.MkdirAll(filepath.Dir(managed), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(managed, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		buf.Reset()
		out, err = previewContainWritablePaths(env, source, configWith(rel), true)
		if err != nil {
			t.Fatalf("relative preview: %v", err)
		}
		if !strings.Contains(string(out), "witness_key_path: "+managed) {
			t.Fatalf("relative preview did not name the managed file:\n%s", out)
		}
		afterRel, err := os.ReadFile(filepath.Clean(managed))
		if err != nil || string(afterRel) != "{}\n" {
			t.Fatalf("relative preview changed the key: %v %q", err, afterRel)
		}
		after, err := os.ReadFile(filepath.Clean(previewKey))
		if err != nil || string(after) != "{}\n" {
			t.Fatalf("preview changed the key: %v %q", err, after)
		}
	})
}

func mustWriteFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func mustWriteSigningKey(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	_, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	if err := signing.SavePrivateKey(priv, path); err != nil {
		t.Fatalf("write signing key %s: %v", path, err)
	}
}

func assertContainFlightRecorderPublicKeySidecar(t *testing.T, keyPath string) {
	t.Helper()

	priv, err := signing.LoadPrivateKeyFile(keyPath)
	if err != nil {
		t.Fatalf("load private key %s: %v", keyPath, err)
	}
	want, err := signing.PublicKeyHexFromPrivateKey(priv)
	if err != nil {
		t.Fatalf("derive public key: %v", err)
	}
	pubPath := keyPath + ".pub"
	raw, err := os.ReadFile(filepath.Clean(pubPath))
	if err != nil {
		t.Fatalf("read public key sidecar %s: %v", pubPath, err)
	}
	if string(raw) != want+"\n" {
		t.Fatalf("public key sidecar = %q, want %q", raw, want+"\n")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(pubPath)
		if err != nil {
			t.Fatalf("stat public key sidecar %s: %v", pubPath, err)
		}
		if got := info.Mode().Perm(); got != modeConfigSecret {
			t.Fatalf("public key sidecar mode = %s, want %s", got, modeConfigSecret)
		}
	}
}

// TestMigrateTLSCA_FollowsPipelockHome pins that contain migration copies the
// CA the operator's proxy actually loads. With PIPELOCK_HOME set, that is the
// CA under PIPELOCK_HOME, not an older one left in ~/.pipelock.
func TestMigrateTLSCA_FollowsPipelockHome(t *testing.T) {
	for _, tc := range []struct {
		name         string
		pipelockHome func(home string) string
		want         string
		wantErr      string
	}{
		{name: "no pipelock home keeps the operator default", pipelockHome: func(string) string { return "" }, want: "OLD-CA\n"},
		{name: "PIPELOCK_HOME inside the operator home wins", pipelockHome: func(home string) string { return filepath.Join(home, "plhome") }, want: "NEW-CA\n"},
		{name: "PIPELOCK_HOME outside the operator home is refused", pipelockHome: func(string) string { return filepath.Join(os.TempDir(), "external-plhome") }, wantErr: "set tls_interception.ca_cert and ca_key explicitly"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _, _ := newFakeEnv(t)
			home := t.TempDir()
			origLookup := env.lookupUser
			env.lookupUser = func(name string) (*user.User, error) {
				if name == containInstallOperatorUser {
					return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
				}
				return origLookup(name)
			}
			mustWriteFile(t, filepath.Join(home, ".pipelock", "ca.pem"), "OLD-CA\n")
			mustWriteFile(t, filepath.Join(home, ".pipelock", "ca-key.pem"), "OLD-KEY\n")
			mustWriteFile(t, filepath.Join(home, "plhome", "ca.pem"), "NEW-CA\n")
			mustWriteFile(t, filepath.Join(home, "plhome", "ca-key.pem"), "NEW-KEY\n")
			orig := signing.PipelockHome
			signing.PipelockHome = ""
			t.Cleanup(func() { signing.PipelockHome = orig })
			t.Setenv("PIPELOCK_HOME", tc.pipelockHome(home))

			configDir := filepath.Join(home, ".config", "pipelock")
			data := []byte("tls_interception:\n  enabled: true\n")
			_, _, err := migratePipelockConfigForContain(env, filepath.Join(configDir, "pipelock.yaml"), data)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("migrate err = %v, want containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("migrate: %v", err)
			}
			got, err := os.ReadFile(filepath.Join(env.configDir, "tls", "ca.pem"))
			if err != nil {
				t.Fatalf("read migrated CA: %v", err)
			}
			if string(got) != tc.want {
				t.Fatalf("migrated CA = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestUndoNewMigratedFileKeepsOlderBackup(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	src := filepath.Join(t.TempDir(), "source")
	dest := filepath.Join(env.configDir, "migrated-file")
	mustWriteFile(t, src, "candidate\n")
	mustWriteFile(t, dest+".bak", "older backup\n")
	ctx := &configMigrationContext{env: env}
	if err := copyConfigFile(ctx, src, dest, modeConfigSecret); err != nil {
		t.Fatal(err)
	}
	if err := cleanupMigratedConfigArtifacts(env, ctx.artifacts); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("rollback populated a previously missing destination: %v", err)
	}
	if got, err := os.ReadFile(filepath.Clean(dest + ".bak")); err != nil || string(got) != "older backup\n" {
		t.Errorf("older backup changed: %q, %v", got, err)
	}
	if !migratedFilesRestored(env, ctx.artifacts) {
		t.Error("rollback did not recognize the original absent destination")
	}
}

func TestUndoReplacedMigratedFileRefusesMissingBackup(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	src := filepath.Join(t.TempDir(), "source")
	dest := filepath.Join(env.configDir, "migrated-file")
	mustWriteFile(t, src, "candidate\n")
	mustWriteFile(t, dest, "previous\n")
	ctx := &configMigrationContext{env: env}
	if err := copyConfigFile(ctx, src, dest, modeConfigSecret); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(dest + ".bak"); err != nil {
		t.Fatal(err)
	}
	if err := cleanupMigratedConfigArtifacts(env, ctx.artifacts); err == nil {
		t.Error("undo succeeded despite the missing prior version")
	}
	if migratedFilesRestored(env, ctx.artifacts) {
		t.Error("undo allowed a restart without the prior version")
	}
	if got, err := os.ReadFile(filepath.Clean(dest)); err != nil || string(got) != "candidate\n" {
		t.Errorf("undo removed the only remaining file: %q, %v", got, err)
	}
}

func mustWriteJSONSigningKey(t *testing.T, path string, purpose signing.KeyPurpose) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	pub, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	body := fmt.Sprintf("{\"schema_version\":1,\"purpose\":%q,\"key_id\":\"test-key\",\"public\":\"%x\",\"private\":\"%x\"}\n", purpose, pub, priv)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write json signing key %s: %v", path, err)
	}
}

func TestMigratePipelockConfigForContain_ValidatesRetainedEd25519SigningKeys(t *testing.T) {
	for _, fieldCase := range []struct {
		name       string
		field      string
		configWith func(path string) []byte
		preview    bool
	}{
		{
			name:  "flight_recorder.signing_key_path",
			field: "flight_recorder.signing_key_path",
			configWith: func(keyPath string) []byte {
				return []byte("flight_recorder:\n  enabled: true\n  signing_key_path: " + keyPath + "\n")
			},
			preview: false,
		},
		{
			name:  "mediation_envelope.signing_key_path",
			field: "mediation_envelope.signing_key_path",
			configWith: func(keyPath string) []byte {
				return []byte("mediation_envelope:\n  enabled: true\n  sign: true\n  signing_key_path: " + keyPath + "\n")
			},
			preview: true,
		},
	} {
		t.Run(fieldCase.name, func(t *testing.T) {
			env, _, buf := newFakeEnv(t)
			home := t.TempDir()
			origLookup := env.lookupUser
			env.lookupUser = func(name string) (*user.User, error) {
				if name == containInstallOperatorUser {
					return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
				}
				return origLookup(name)
			}
			sourceDir := t.TempDir()
			source := filepath.Join(sourceDir, "pipelock.yaml")
			migrate := func(t *testing.T, keyPath string) ([]byte, []migratedConfigArtifact, error) {
				t.Helper()
				buf.Reset()
				return migratePipelockConfigForContain(env, source, fieldCase.configWith(keyPath))
			}

			t.Run("healthy versioned absolute", func(t *testing.T) {
				kept := filepath.Join(t.TempDir(), "signing.key")
				mustWriteSigningKey(t, kept)
				before, err := os.ReadFile(filepath.Clean(kept))
				if err != nil {
					t.Fatal(err)
				}
				out, _, err := migrate(t, kept)
				if err != nil {
					t.Fatalf("retained versioned key: %v", err)
				}
				if !strings.Contains(string(out), "signing_key_path: "+kept) {
					t.Fatalf("retained path changed:\n%s", out)
				}
				after, err := os.ReadFile(filepath.Clean(kept))
				if err != nil || string(after) != string(before) {
					t.Fatalf("retained key mutated: err=%v", err)
				}
			})

			t.Run("healthy json keyfile absolute", func(t *testing.T) {
				kept := filepath.Join(t.TempDir(), "signing.json")
				mustWriteJSONSigningKey(t, kept, signing.PurposeReceiptSigning)
				before, err := os.ReadFile(filepath.Clean(kept))
				if err != nil {
					t.Fatal(err)
				}
				out, _, err := migrate(t, kept)
				if err != nil {
					t.Fatalf("retained JSON keyfile: %v", err)
				}
				if !strings.Contains(string(out), "signing_key_path: "+kept) {
					t.Fatalf("retained path changed:\n%s", out)
				}
				after, err := os.ReadFile(filepath.Clean(kept))
				if err != nil || string(after) != string(before) {
					t.Fatalf("retained JSON key mutated: err=%v", err)
				}
			})

			t.Run("relative uses managed config dir", func(t *testing.T) {
				rel := filepath.Join("keys", fieldCase.name+"-retained.key")
				managed := filepath.Join(env.configDir, rel)
				mustWriteSigningKey(t, managed)
				out, _, err := migrate(t, rel)
				if err != nil {
					t.Fatalf("managed relative key: %v", err)
				}
				if !strings.Contains(string(out), "signing_key_path: "+managed) {
					t.Fatalf("relative path not rewritten to managed dir:\n%s", out)
				}
			})

			bad := filepath.Join(t.TempDir(), "bad-signing.key")
			for _, tc := range []struct {
				name  string
				write func(t *testing.T)
			}{
				{name: "damaged", write: func(t *testing.T) {
					if err := os.WriteFile(bad, []byte("not-a-key\n"), 0o600); err != nil {
						t.Fatal(err)
					}
				}},
				{name: "missing", write: func(t *testing.T) {
					_ = os.Remove(bad)
				}},
				{name: "world readable", write: func(t *testing.T) {
					mustWriteSigningKey(t, bad)
					if err := os.Chmod(bad, 0o644); err != nil { // #nosec G302 -- loader must reject world-readable private key
						t.Fatal(err)
					}
				}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					if tc.name == "world readable" && runtime.GOOS == "windows" {
						t.Skip("POSIX mode bits")
					}
					tc.write(t)
					before := ""
					if raw, err := os.ReadFile(filepath.Clean(bad)); err == nil {
						before = string(raw)
					}
					_, artifacts, err := migrate(t, bad)
					if err == nil || !strings.Contains(err.Error(), fieldCase.field) {
						t.Fatalf("bad retained key accepted: %v", err)
					}
					if cleanupErr := cleanupMigratedConfigArtifacts(env, artifacts); cleanupErr != nil {
						t.Fatalf("rollback: %v", cleanupErr)
					}
					if before != "" {
						after, readErr := os.ReadFile(filepath.Clean(bad))
						if readErr != nil || string(after) != before {
							t.Fatalf("retained file changed: err=%v", readErr)
						}
					}
				})
			}

			t.Run("symlink", func(t *testing.T) {
				if runtime.GOOS == "windows" {
					t.Skip("symlink")
				}
				target := filepath.Join(t.TempDir(), "target.key")
				mustWriteSigningKey(t, target)
				link := filepath.Join(t.TempDir(), "signing.key")
				if err := os.Symlink(target, link); err != nil {
					t.Skip("symlink: " + err.Error())
				}
				if _, _, err := migrate(t, link); err == nil || !strings.Contains(err.Error(), "symlink") {
					t.Fatalf("symlink retained key accepted: %v", err)
				}
			})

			t.Run("preview stays metadata-only", func(t *testing.T) {
				previewKey := filepath.Join(t.TempDir(), "preview-bad.key")
				if err := os.WriteFile(previewKey, []byte("not-a-key\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				buf.Reset()
				out, err := previewContainWritablePaths(env, source, fieldCase.configWith(previewKey), true)
				if err != nil {
					t.Fatalf("preview: %v", err)
				}
				if !strings.Contains(string(out), previewKey) {
					t.Fatalf("preview rewrote retained path:\n%s", out)
				}
				if fieldCase.preview {
					if !strings.Contains(buf.String(), "[INFO]") || strings.Contains(buf.String(), "not-a-key") {
						t.Fatalf("preview output:\n%s", buf.String())
					}
				} else if strings.Contains(buf.String(), fieldCase.field) {
					t.Fatalf("recorder signing key should stay absent from preview copy list:\n%s", buf.String())
				}
			})
		})
	}

	t.Run("mediation_envelope home copy validates key", func(t *testing.T) {
		env, _, _ := newFakeEnv(t)
		home := t.TempDir()
		origLookup := env.lookupUser
		env.lookupUser = func(name string) (*user.User, error) {
			if name == containInstallOperatorUser {
				return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
			}
			return origLookup(name)
		}
		configDir := filepath.Join(home, ".config", "pipelock")
		keyPath := filepath.Join(configDir, "keys", "envelope.key")
		mustWriteSigningKey(t, keyPath)
		cfg := []byte("mediation_envelope:\n  enabled: true\n  sign: true\n  signing_key_path: " + keyPath + "\n")
		out, _, err := migratePipelockConfigForContain(env, filepath.Join(configDir, "pipelock.yaml"), cfg)
		if err != nil {
			t.Fatalf("valid home mediation key: %v", err)
		}
		dest := filepath.Join(env.configDir, "keys", "mediation-envelope-signing.key")
		if !strings.Contains(string(out), "signing_key_path: "+dest) {
			t.Fatalf("migrated mediation key path:\n%s", out)
		}
		if err := os.WriteFile(keyPath, []byte("damaged\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, artifacts, err := migratePipelockConfigForContain(env, filepath.Join(configDir, "pipelock.yaml"), cfg); err == nil || !strings.Contains(err.Error(), "mediation_envelope.signing_key_path") {
			t.Fatalf("damaged home mediation key accepted: %v", err)
		} else if cleanupErr := cleanupMigratedConfigArtifacts(env, artifacts); cleanupErr != nil {
			t.Fatalf("rollback damaged mediation key: %v", cleanupErr)
		}
	})
}
