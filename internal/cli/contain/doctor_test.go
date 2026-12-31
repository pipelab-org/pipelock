// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
)

// scriptedRun is an injectable runCommand whose output/exit/err are decided by
// inspecting the args, so each doctor check can be driven deterministically.
type scriptedRun func(args []string) (string, int, error)

func (s scriptedRun) cmd(_ context.Context, _ string, args ...string) (string, int, error) {
	return s(args)
}

func newDoctorEnv(t *testing.T, run scriptedRun) *doctorEnv {
	t.Helper()
	env := defaultDoctorEnv()
	// Preparing a mount check resolves the service user and groups before
	// calling the injected runner. Keep both lookups off the test host.
	env.lookupUser = containTestLookup
	env.groupIDs = func(u *user.User) ([]string, error) { return []string{u.Gid}, nil }
	env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
		if name == "/usr/bin/systemd-run" {
			return "LOOPBACK_PASS", 0, nil
		}
		return run.cmd(ctx, name, args...)
	}
	counter := uint64(10)
	env.dropCounter = func(context.Context) (uint64, error) {
		counter++
		return counter, nil
	}
	env.chainStructure = func(context.Context) doctorResult {
		return pass("managed chain structure is as installed; enforcement is observed by the raw-egress check")
	}
	env.doorwaySockets = func(context.Context) doctorResult {
		return pass("all managed doorway sockets are enabled and active")
	}
	env.dialCtx = func(_ context.Context, _, _ string, _ time.Duration) (net.Conn, error) {
		return &fakeConn{}, nil
	}
	env.readFile = func(string) ([]byte, error) { return nil, errors.New("no read") }
	env.stat = func(string) (os.FileInfo, error) { return nil, nil } // shim present
	env.filesystemProbe = func(context.Context, *probeEnv) (string, string) {
		return statusFilesystemOff, "filesystem profile: off"
	}
	env.runtimeSocketProbe = func(context.Context, *doctorEnv) doctorResult {
		return pass("managed runtime socket mounts are present")
	}
	return env
}

func TestDoctorDisabledForwardingRemedy(t *testing.T) {
	env := newDoctorEnv(t, func([]string) (string, int, error) {
		return "CONNECT tunnel failed, response 405", 56, nil
	})
	env.configPath = filepath.Join(t.TempDir(), "pipelock.yaml")
	if err := os.WriteFile(env.configPath, []byte("forward_proxy:\n  enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env.readFile = os.ReadFile
	for _, check := range []func(context.Context, *doctorEnv) doctorResult{checkCurlThroughProxy, checkPythonThroughProxy} {
		res := check(context.Background(), env)
		if !strings.Contains(res.remediation, "forward_proxy.enabled") {
			t.Fatalf("ineffective remedy: %+v", res)
		}
	}
}

func TestDoctorForwardProxyAttribution(t *testing.T) {
	tests := []struct {
		name     string
		body     string
		disabled bool
	}{
		{"omitted", "mode: balanced\n", true},
		{"null section", "forward_proxy: null\n", true},
		{"blank section", "forward_proxy:\n", true},
		{"null enabled", "forward_proxy:\n  enabled: null\n", true},
		{"blank enabled", "forward_proxy:\n  enabled:\n", true},
		{"false", "forward_proxy:\n  enabled: false\n", true},
		{"true unrelated 405", "forward_proxy:\n  enabled: true\n", false},
		{"malformed", "forward_proxy: [\n", false},
		{"invalid boolean", "forward_proxy:\n  enabled: invalid\n", false},
		{"unknown field", "unknown_field: true\n", false},
		{"unreadable", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			env := newDoctorEnv(t, func([]string) (string, int, error) {
				calls++
				return "CONNECT tunnel failed, response 405\n405", 56, nil
			})
			env.configPath = filepath.Join(t.TempDir(), "pipelock.yaml")
			if tc.name != "unreadable" {
				if err := os.WriteFile(env.configPath, []byte(tc.body), 0o600); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Mkdir(env.configPath, 0o750); err != nil {
				t.Fatal(err)
			}
			checks := []func(context.Context, *doctorEnv) doctorResult{checkCurlThroughProxy, checkPythonThroughProxy, checkNodeThroughProxy, checkDNSFailure}
			for _, check := range checks {
				res := check(context.Background(), env)
				if strings.Contains(res.remediation, "forward_proxy.enabled: true") != tc.disabled {
					t.Fatalf("attribution = %+v", res)
				}
				if tc.disabled && (res.status != statusFail || res.class != classInfra || !strings.Contains(res.remediation, env.configPath)) {
					t.Fatalf("disabled forwarding = %+v", res)
				}
			}
			if tc.disabled && calls != 0 {
				t.Fatalf("disabled config still ran %d probes", calls)
			}
			if !tc.disabled && calls != len(checks) {
				t.Fatalf("unknown/enabled config suppressed probes: %d", calls)
			}
		})
	}
}

func TestDoctorForwardProxyRemedyOutput(t *testing.T) {
	for _, jsonOutput := range []bool{false, true} {
		t.Run(strconv.FormatBool(jsonOutput), func(t *testing.T) {
			env := allPassDoctorEnv(t)
			env.configPath = filepath.Join(t.TempDir(), "pipelock.yaml")
			if err := os.WriteFile(env.configPath, []byte("forward_proxy:\n  enabled: false\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := &cobra.Command{}
			var out bytes.Buffer
			cmd.SetOut(&out)
			if err := runDoctor(cmd, env, doctorOpts{jsonOutput: jsonOutput}); err == nil {
				t.Fatal("disabled forwarding reported success")
			}
			if !jsonOutput {
				if !strings.Contains(out.String(), "[FAIL] check 2") || !strings.Contains(out.String(), "forward_proxy.enabled: true") {
					t.Fatalf("text output: %s", out.String())
				}
				return
			}
			seen := 0
			for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
				var record doctorRecord
				if err := json.Unmarshal([]byte(line), &record); err != nil {
					t.Fatal(err)
				}
				if record.Check >= 2 && record.Check <= 5 {
					seen++
					if record.Status != statusFail || record.Class != classInfra || !strings.Contains(record.Remediation, "forward_proxy.enabled: true") {
						t.Fatalf("JSON record: %+v", record)
					}
				}
			}
			if seen != 4 {
				t.Fatalf("got %d forwarding records", seen)
			}
		})
	}
}

func TestDoctorVerifyRunFilesystemProfileInputsMatch(t *testing.T) {
	t.Setenv("DISPLAY", "")
	t.Setenv("SUDO_USER", "operator")
	const (
		configPath = "/fixture/pipelock.yaml"
		invPath    = "/fixture/workspaces.json"
		agentUser  = "pipelock-agent"
		agentHome  = "/home/pipelock-agent"
	)
	yamlText := []byte("containment:\n  filesystem:\n    mode: enforce\nflight_recorder:\n  signing_key_path: /var/lib/pipelock/signing.key\n  dir: /var/lib/pipelock/flight\n")
	inventory := []byte(`{"workspaces":[{"path":"/srv/granted","mode":"rw","agent_user":"pipelock-agent"}]}`)
	read := func(path string) ([]byte, error) {
		switch path {
		case configPath:
			return yamlText, nil
		case invPath:
			return inventory, nil
		default:
			return nil, os.ErrNotExist
		}
	}
	stat := func(path string) (os.FileInfo, error) {
		if path == defaultXvfbPath {
			return nil, nil
		}
		return nil, os.ErrNotExist
	}
	lookup := func(name string) (*user.User, error) {
		if name == "operator" {
			return &user.User{Username: name, HomeDir: "/home/operator"}, nil
		}
		return nil, errors.New("unknown user")
	}
	now := func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }
	apply := func(probe *probeEnv) {
		t.Helper()
		probe.configPath = configPath
		probe.configDir = "/fixture"
		probe.agentUserName = agentUser
		probe.agentHome = agentHome
		probe.operatorUser = "operator"
		probe.workspaceInvPath = invPath
		probe.readFile = read
		probe.stat = stat
		probe.lookupUser = lookup
		probe.now = now
		probe.display = ""
	}
	loadGrants := func(probe *probeEnv) {
		t.Helper()
		inv, err := loadWorkspaceInventoryFrom(probe.readFile, probe.workspaceInvPath)
		if err != nil {
			t.Fatal(err)
		}
		probe.workspaceGrants = grantsForAgent(inv.Workspaces, probe.agentUserName)
	}

	doctorProbe := filesystemProbeEnvForDoctor(&doctorEnv{
		configPath:       configPath,
		configDir:        "/fixture",
		agentUserName:    agentUser,
		agentHome:        agentHome,
		operatorUser:     "operator",
		workspaceInvPath: invPath,
		readFile:         read,
		stat:             stat,
		lookupUser:       lookup,
		now:              now,
	})
	verifyProbe := defaultProbeEnv()
	apply(verifyProbe)
	loadGrants(verifyProbe)
	runProbe := defaultProbeEnv()
	apply(runProbe)
	loadGrants(runProbe)
	cfg, err := loadProbeConfig(runProbe)
	if err != nil {
		t.Fatal(err)
	}
	runProbe.display = resolveLaunchDisplay(cfg, runProbe.display, probeXvfbPresent(runProbe))

	doctorIn, err := filesystemProfileInputForProbe(doctorProbe, doctorProbe.agentHome)
	if err != nil {
		t.Fatal(err)
	}
	verifyIn, err := filesystemProfileInputForProbe(verifyProbe, verifyProbe.agentHome)
	if err != nil {
		t.Fatal(err)
	}
	runIn, err := filesystemProfileInputForProbe(runProbe, runProbe.agentHome)
	if err != nil {
		t.Fatal(err)
	}
	wantSocket := displaySocketPath(99)
	for _, in := range []filesystemProfileInput{doctorIn, verifyIn, runIn} {
		if in.DisplaySocket != wantSocket || in.OperatorHome != "/home/operator" || in.Mode != "enforce" || in.AgentHome != agentHome || in.AgentUser != agentUser {
			t.Fatalf("profile input = %+v", in)
		}
		if len(in.Grants) != 1 || in.Grants[0].Path != "/srv/granted" || in.Grants[0].Mode != "rw" {
			t.Fatalf("grants = %+v", in.Grants)
		}
		if len(in.RequiredSecretPaths) != 1 || in.RequiredSecretPaths[0] != "/var/lib/pipelock/signing.key" {
			t.Fatalf("required secrets = %+v", in.RequiredSecretPaths)
		}
		if len(in.OptionalSecretPaths) != 1 || in.OptionalSecretPaths[0] != "/var/lib/pipelock/flight" {
			t.Fatalf("optional secrets = %+v", in.OptionalSecretPaths)
		}
	}
}

func TestDoctorOperatorIdentityNamesSudo(t *testing.T) {
	env := &doctorEnv{
		configPath:   "/fixture/pipelock.yaml",
		operatorUser: "",
		readFile: func(string) ([]byte, error) {
			return []byte("containment:\n  filesystem:\n    mode: enforce\n"), nil
		},
	}
	result := checkFilesystemConfinement(context.Background(), env)
	if result.status != statusFail {
		t.Fatalf("status=%s detail=%s", result.status, result.detail)
	}
	if !strings.Contains(result.detail, "run this command through sudo from the operator account") {
		t.Fatalf("detail = %q", result.detail)
	}
	if result.remediation != "run this command through sudo from the operator account" {
		t.Fatalf("remediation = %q", result.remediation)
	}
}

func TestDoctorViewerMissingConfigurationAndRFB(t *testing.T) {
	root := t.TempDir()
	env := &doctorEnv{
		configPath: filepath.Join(root, "missing.yaml"),
		agentHome:  root,
		stat:       os.Stat,
	}
	service := checkDoctorViewerService(context.Background(), env)
	if service.status != statusFail || !strings.Contains(service.detail, "viewer config missing:") || !strings.Contains(service.remediation, "check display viewer configuration") {
		t.Fatalf("missing viewer config = %+v", service)
	}
	// Xvnc discovery stats fixed install paths; report them all absent so a
	// workstation with TigerVNC installed cannot decide this case.
	env.stat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	rfb := checkDoctorDisplayRFB(context.Background(), env)
	if rfb.status != statusFail || !strings.Contains(rfb.detail, "TigerVNC Xvnc missing") {
		t.Fatalf("missing RFB server = %+v", rfb)
	}
}

func TestDoctorCounterProbeEnvUsesLiveDoctorOverrides(t *testing.T) {
	base := &probeEnv{port: defaultProxyPort, agentUserName: defaultAgentUser}
	doctor := &doctorEnv{port: 9443, agentUserName: "custom-agent"}

	got := doctorCounterProbeEnv(base, doctor)
	if got.port != doctor.port {
		t.Fatalf("counter probe port = %d, want live doctor port %d", got.port, doctor.port)
	}
	if got.agentUserName != doctor.agentUserName {
		t.Fatalf("counter probe agent = %q, want live doctor agent %q", got.agentUserName, doctor.agentUserName)
	}
	if base.port != defaultProxyPort || base.agentUserName != defaultAgentUser {
		t.Fatalf("base probe env was mutated: port=%d agent=%q", base.port, base.agentUserName)
	}
}

func TestDoctorDoorwaySocketReaderConfigAvailability(t *testing.T) {
	for _, tc := range []struct {
		name       string
		readErr    error
		wantStatus string
		wantDetail string
	}{
		{"unreadable config", os.ErrPermission, statusUnknown, "could not be read"},
		{"absent config", os.ErrNotExist, statusPass, "enabled and active"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			base := diagnosticDoorwayEnv(nil)
			base.configPath = "/etc/pipelock/pipelock.yaml"
			readFile := base.readFile
			base.readFile = func(path string) ([]byte, error) {
				if path == base.configPath {
					return nil, tc.readErr
				}
				return readFile(path)
			}
			runCmd := base.runCmd
			base.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
				calls++
				return runCmd(ctx, name, args...)
			}

			doctor := &doctorEnv{port: defaultProxyPort, agentUserName: testAgentUser}
			result := doctorDoorwaySocketReader(base, doctor)(context.Background())
			if result.status != tc.wantStatus || !strings.Contains(result.detail, tc.wantDetail) {
				t.Fatalf("result = (%q, %q), want %q containing %q", result.status, result.detail, tc.wantStatus, tc.wantDetail)
			}
			// Six enablement/activity reads plus the forwarder readiness read.
			if tc.wantStatus == statusUnknown && calls != 0 || tc.wantStatus == statusPass && calls != 7 {
				t.Fatalf("socket probe calls = %d for %s", calls, tc.name)
			}
		})
	}
}

func TestDoctorDropCounterReaderUsesLiveDoctorOverrides(t *testing.T) {
	base := &probeEnv{}
	doctor := &doctorEnv{port: 9443, agentUserName: "custom-agent"}
	base.dropCounter = func(_ context.Context, got *probeEnv) (uint64, error) {
		if got.port != doctor.port || got.agentUserName != doctor.agentUserName {
			t.Fatalf("counter env = port %d agent %q, want port %d agent %q",
				got.port, got.agentUserName, doctor.port, doctor.agentUserName)
		}
		return 42, nil
	}

	got, err := doctorDropCounterReader(base, doctor)(context.Background())
	if err != nil {
		t.Fatalf("counter read: %v", err)
	}
	if got != 42 {
		t.Fatalf("counter = %d, want 42", got)
	}
}

func TestDoctorChainStructureReader(t *testing.T) {
	rules := renderNFTRules(1000, 988, 987, defaultProxyPort, defaultNFTTable, defaultNFTChain)
	healthy := nftListingForTest(rules)
	base := makeProbeEnv(t, func(e *probeEnv) {
		e.operatorUser = testOperatorUser
		e.lookupUser = containTestLookup
		e.nftRulesPath = "rules.nft"
		e.readFile = func(path string) ([]byte, error) {
			if path == e.configPath {
				return nil, os.ErrNotExist
			}
			return []byte(rules), nil
		}
		e.runCmd = func(context.Context, string, ...string) (string, int, error) {
			return healthy, 0, nil
		}
	})
	doctor := &doctorEnv{port: defaultProxyPort, agentUserName: testAgentUser}
	reader := doctorChainStructureReader(base, doctor)
	if res := reader(context.Background()); res.status != statusPass || !strings.Contains(res.detail, "enforcement is observed") {
		t.Fatalf("clean structure = (%q, %q)", res.status, res.detail)
	}

	t.Run("saved rules differ from healthy live listing", func(t *testing.T) {
		probe := *base
		probe.readFile = func(path string) ([]byte, error) {
			if path == probe.nftRulesPath {
				return []byte(rules + "# local note\n"), nil
			}
			return base.readFile(path)
		}
		res := doctorChainStructureReader(&probe, doctor)(t.Context())
		if res.status != statusFail || !strings.Contains(res.detail, "rules differ") || res.remediation != nftReloadRemedy {
			t.Errorf("saved rules drift = %+v", res)
		}
	})

	t.Run("unreadable listener config", func(t *testing.T) {
		probe := *base
		probe.readFile = func(path string) ([]byte, error) {
			if path == probe.configPath {
				return nil, os.ErrPermission
			}
			return base.readFile(path)
		}
		res := doctorChainStructureReader(&probe, doctor)(t.Context())
		if res.status != statusUnknown || !strings.Contains(res.detail, "read managed listener config") || res.remediation == nftReloadRemedy {
			t.Errorf("unreadable config = %+v", res)
		}
	})

	base.runCmd = func(context.Context, string, ...string) (string, int, error) {
		return nftListingForTest(strings.Replace(healthy,
			"meta skuid 987 ip daddr 127.0.0.1 tcp dport 8888 accept",
			"meta skuid 987 accept\n\t\tmeta skuid 987 ip daddr 127.0.0.1 tcp dport 8888 accept", 1)), 0, nil
	}
	if res := reader(context.Background()); res.status != statusFail || !strings.Contains(res.detail, "meta skuid 987 accept") {
		t.Fatalf("bypass structure = (%q, %q)", res.status, res.detail)
	}

	base.runCmd = func(context.Context, string, ...string) (string, int, error) {
		return nftListingForTest(strings.Replace(healthy,
			"meta skuid 987 ip daddr 127.0.0.1 tcp dport 8888 accept",
			"meta skuid 12345 accept\n\t\tmeta skuid 987 ip daddr 127.0.0.1 tcp dport 8888 accept", 1)), 0, nil
	}
	if res := reader(context.Background()); res.status != statusPass {
		t.Fatalf("foreign UID accept structure = (%q, %q), want qualified pass: a rule for another UID cannot admit agent packets", res.status, res.detail)
	}

	base.runCmd = func(context.Context, string, ...string) (string, int, error) {
		return nftListingForTest(strings.Replace(healthy,
			"meta skuid 987 ip daddr 127.0.0.1 tcp dport 8888 accept",
			"ip daddr 10.0.0.0/8 accept\n\t\tmeta skuid 987 ip daddr 127.0.0.1 tcp dport 8888 accept", 1)), 0, nil
	}
	if res := reader(context.Background()); res.status != statusFail {
		t.Fatalf("unscoped accept structure = (%q, %q), want fail", res.status, res.detail)
	}

	base.runCmd = func(context.Context, string, ...string) (string, int, error) {
		return "", 1, errors.New("nft: command not found")
	}
	if res := reader(context.Background()); res.status != statusUnknown || !strings.Contains(res.detail, "could not be read") {
		t.Fatalf("unreadable chain structure = (%q, %q), want unknown could-not-be-read", res.status, res.detail)
	}
}

func TestCheckManagedChainStructure_NilReaderIsUnknown(t *testing.T) {
	env := newDoctorEnv(t, func([]string) (string, int, error) { return "200", 0, nil })
	env.chainStructure = nil
	if res := checkManagedChainStructure(context.Background(), env); res.status != statusUnknown {
		t.Fatalf("nil reader = (%q, %q), want unknown", res.status, res.detail)
	}
}

// argsContain reports whether the joined args contain every needle.
func argsContain(args []string, needles ...string) bool {
	joined := strings.Join(args, " ")
	for _, n := range needles {
		if !strings.Contains(joined, n) {
			return false
		}
	}
	return true
}

func TestCheckGatewayHealth(t *testing.T) {
	env := newDoctorEnv(t, func([]string) (string, int, error) { return "", 0, nil })
	if res := checkGatewayHealth(context.Background(), env); res.status != statusPass || !strings.Contains(res.detail, "TCP") || !strings.Contains(res.detail, "does not identify the service") {
		t.Fatalf("a successful dial only confirms a listener: %q (%s)", res.status, res.detail)
	}
	if check := allDoctorChecks()[0]; check.name != "gateway_health" || !strings.Contains(check.desc, "TCP") {
		t.Fatalf("unexpected TCP check: %s (%s)", check.name, check.desc)
	}

	env.dialCtx = func(context.Context, string, string, time.Duration) (net.Conn, error) {
		return nil, errors.New("connection refused")
	}
	res := checkGatewayHealth(context.Background(), env)
	if res.status != statusFail || res.class != classInfra {
		t.Fatalf("dead proxy: got status=%q class=%q", res.status, res.class)
	}
}

func TestNFTOutputConfirmsAbsent(t *testing.T) {
	for out, want := range map[string]bool{
		"Error: No such file or directory; did you mean chain 'x'?": true,
		"Error: chain pipelock_owned_input does not exist":          true,
		"Error: Could not process rule: Operation not permitted":    false,
		"netlink: Error: cache initialization failed":               false,
	} {
		if got := nftOutputConfirmsAbsent(out); got != want {
			t.Errorf("nftOutputConfirmsAbsent(%q) = %t, want %t", out, got, want)
		}
	}
}

func TestCheckCurlThroughProxy(t *testing.T) {
	t.Run("pass on 200", func(t *testing.T) {
		env := newDoctorEnv(t, func(args []string) (string, int, error) {
			if !argsContain(args, "--proxy", "example.com") {
				t.Fatalf("unexpected args: %v", args)
			}
			return "200", 0, nil
		})
		if res := checkCurlThroughProxy(context.Background(), env); res.status != statusPass {
			t.Fatalf("got %q (%s)", res.status, res.detail)
		}
	})
	t.Run("CA error -> infra + ca-refresh", func(t *testing.T) {
		env := newDoctorEnv(t, func([]string) (string, int, error) { return "curl: (60) cert", 60, nil })
		res := checkCurlThroughProxy(context.Background(), env)
		if res.status != statusFail || res.class != classInfra || !strings.Contains(res.remediation, "ca-refresh") ||
			!strings.Contains(res.remediation, env.canaryURL) {
			t.Fatalf("got status=%q class=%q rem=%q", res.status, res.class, res.remediation)
		}
	})
	t.Run("CA file cannot be read", func(t *testing.T) {
		for exit, out := range map[int]string{
			77: "curl: (77) could not load",
			2:  "curl: The file\ncurl: '/etc/pipelock/combined-ca.pem'\ncurl: provided to --cacert does not exist",
		} {
			env := newDoctorEnv(t, func([]string) (string, int, error) { return out, exit, nil })
			res := checkCurlThroughProxy(t.Context(), env)
			if res.status != statusFail || res.class != classInfra || !strings.Contains(res.detail, "CA bundle") ||
				!strings.Contains(res.remediation, env.caBundlePath) || !strings.Contains(res.remediation, "ca-refresh") {
				t.Errorf("unexpected CA file diagnosis for exit %d: %+v", exit, res)
			}
		}
	})
	t.Run("other startup error does not blame the CA file", func(t *testing.T) {
		env := newDoctorEnv(t, func([]string) (string, int, error) { return "curl: (2) failed initialization", 2, nil })
		res := checkCurlThroughProxy(t.Context(), env)
		if res.status != statusFail || res.class != classNone || strings.Contains(res.remediation, "ca-refresh") {
			t.Errorf("unexpected startup diagnosis: %+v", res)
		}
	})
	t.Run("proxy connection failure without a verdict", func(t *testing.T) {
		env := newDoctorEnv(t, func([]string) (string, int, error) { return "curl: (7) refused", 7, nil })
		res := checkCurlThroughProxy(context.Background(), env)
		if res.status != statusFail || res.class != classNone {
			t.Fatalf("got status=%q class=%q", res.status, res.class)
		}
	})
	t.Run("HTTP error without a verdict", func(t *testing.T) {
		env := newDoctorEnv(t, func([]string) (string, int, error) { return "403", 0, nil })
		res := checkCurlThroughProxy(context.Background(), env)
		if res.status != statusFail || res.class != classNone {
			t.Fatalf("got status=%q class=%q", res.status, res.class)
		}
	})
	t.Run("sudo refusal -> skip", func(t *testing.T) {
		env := newDoctorEnv(t, func([]string) (string, int, error) { return "sudo: a password is required", 1, nil })
		res := checkCurlThroughProxy(context.Background(), env)
		if res.status != statusSkip || !strings.Contains(res.remediation, "root") {
			t.Fatalf("got status=%q rem=%q", res.status, res.remediation)
		}
	})
	t.Run("agent missing -> skip install", func(t *testing.T) {
		env := newDoctorEnv(t, func([]string) (string, int, error) { return "sudo: unknown user: pipelock-agent", 1, nil })
		res := checkCurlThroughProxy(context.Background(), env)
		if res.status != statusSkip || !strings.Contains(res.remediation, "install") {
			t.Fatalf("got status=%q rem=%q", res.status, res.remediation)
		}
	})
}

func TestCheckPythonThroughProxy(t *testing.T) {
	t.Run("pass", func(t *testing.T) {
		env := newDoctorEnv(t, func(args []string) (string, int, error) {
			if !argsContain(args, "pipelock-python") {
				t.Fatalf("did not use wrapper: %v", args)
			}
			return "200", 0, nil
		})
		if res := checkPythonThroughProxy(context.Background(), env); res.status != statusPass {
			t.Fatalf("got %q (%s)", res.status, res.detail)
		}
	})
	t.Run("missing python -> skip", func(t *testing.T) {
		env := newDoctorEnv(t, func([]string) (string, int, error) { return "not found", 127, nil })
		if res := checkPythonThroughProxy(context.Background(), env); res.status != statusSkip {
			t.Fatalf("got %q", res.status)
		}
	})
	t.Run("client error without a verdict", func(t *testing.T) {
		env := newDoctorEnv(t, func([]string) (string, int, error) { return "boom", 1, nil })
		res := checkPythonThroughProxy(context.Background(), env)
		if res.status != statusFail || res.class != classNone {
			t.Fatalf("got status=%q class=%q", res.status, res.class)
		}
	})
}

func TestPythonProbeReportsFinalError(t *testing.T) {
	env := newDoctorEnv(t, func([]string) (string, int, error) {
		return "Traceback (most recent call last):\n  File \"example.py\", line 1\nProxyError: Tunnel connection failed: 403 Forbidden\n", 1, nil
	})
	res := checkPythonThroughProxy(t.Context(), env)
	if res.status != statusFail || res.class != classNone ||
		!strings.Contains(res.detail, "ProxyError: Tunnel connection failed: 403 Forbidden") ||
		strings.Contains(res.detail, "example.py") {
		t.Fatalf("expected the final exception without stack frames: %+v", res)
	}
}

func TestCheckNodeThroughProxy(t *testing.T) {
	t.Run("pass", func(t *testing.T) {
		env := newDoctorEnv(t, func(args []string) (string, int, error) {
			if !argsContain(args, "pipelock-node") {
				t.Fatalf("did not use wrapper: %v", args)
			}
			return "200", 0, nil
		})
		// Native proxy support can work without an undici module for the shim.
		if res := checkNodeThroughProxy(t.Context(), env); res.status != statusPass || res.detail != "HTTP 200 via the pipelock-node wrapper" {
			t.Fatalf("got %q (%s)", res.status, res.detail)
		}
	})
	t.Run("missing shim -> skip", func(t *testing.T) {
		env := newDoctorEnv(t, func([]string) (string, int, error) { return "200", 0, nil })
		env.stat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
		res := checkNodeThroughProxy(context.Background(), env)
		if res.status != statusSkip || !strings.Contains(res.detail, "shim") {
			t.Fatalf("got status=%q detail=%q", res.status, res.detail)
		}
	})
	t.Run("missing node -> skip", func(t *testing.T) {
		env := newDoctorEnv(t, func([]string) (string, int, error) { return "", 127, nil })
		if res := checkNodeThroughProxy(context.Background(), env); res.status != statusSkip {
			t.Fatalf("got %q", res.status)
		}
	})
	t.Run("fetch error without a verdict", func(t *testing.T) {
		env := newDoctorEnv(t, func([]string) (string, int, error) { return "fetch failed", 1, nil })
		res := checkNodeThroughProxy(context.Background(), env)
		if res.status != statusFail || res.class != classNone || !strings.Contains(res.detail, "fetch failed") {
			t.Fatalf("got status=%q class=%q rem=%q", res.status, res.class, res.remediation)
		}
	})
}

func TestCheckDNSFailure(t *testing.T) {
	const (
		forbidden   = "HTTP/1.1 403 Forbidden\r\n"
		badGateway  = "HTTP/1.1 502 Bad Gateway\r\n"
		unavailable = "HTTP/1.1 503 Service Unavailable\r\n"
		ssrfReason  = "X-Pipelock-Block-Reason: ssrf_private_ip\r\n"
		ssrfLayer   = "X-Pipelock-Block-Reason-Layer: ssrf\r\n"
	)
	for _, tc := range []struct {
		name, response, status, reason, want, remedy string
		exitCode                                     int
	}{
		{"SSRF refusal", forbidden + ssrfReason + ssrfLayer + "\r\n", "403", "ssrf_private_ip", statusPass, "", 7},
		{"plain dial failure", badGateway + "Content-Type: text/plain\r\n\r\n", "502", "", statusPass, "", 7},
		{"port policy", forbidden + "X-Pipelock-Block-Reason: connect_port_not_allowed\r\n\r\n", "403", "connect_port_not_allowed", statusUnknown, "forward_proxy.connect_ports", 56},
		{"domain policy", forbidden + "X-Pipelock-Block-Reason: domain_blocklist\r\n\r\n", "403", "domain_blocklist", statusUnknown, "domain blocklist", 56},
		{"strict allowlist", forbidden + "X-Pipelock-Block-Reason: domain_not_allowed\r\n\r\n", "403", "domain_not_allowed", statusUnknown, "api_allowlist", 56},
		{"legacy strict allowlist", forbidden + "X-Pipelock-Block-Reason: parse_error\r\nX-Pipelock-Block-Reason-Layer: allowlist\r\n\r\n", "403", "parse_error", statusUnknown, "strict-mode allowlist", 56},
		{"parser", forbidden + "X-Pipelock-Block-Reason: parse_error\r\nX-Pipelock-Block-Reason-Layer: parser\r\n\r\n", "403", "parse_error", statusUnknown, "inspect Pipelock logs", 56},
		{"kill switch", unavailable + "X-Pipelock-Block-Reason: kill_switch_active\r\n\r\n", "503", "kill_switch_active", statusUnknown, "kill switch", 56},
		{"tunnel capacity", unavailable + "X-Pipelock-Block-Reason: rate_limit\r\nX-Pipelock-Block-Reason-Layer: tunnel_capacity\r\n\r\n", "503", "rate_limit", statusUnknown, "tunnel capacity", 56},
		{"rate limit", "HTTP/1.1 429 Too Many Requests\r\nX-Pipelock-Block-Reason: rate_limit\r\n\r\n", "429", "rate_limit", statusUnknown, "rate limit", 56},
		{"pattern unavailable", unavailable + "X-Pipelock-Block-Reason: pattern_unavailable\r\n\r\n", "503", "pattern_unavailable", statusUnknown, "scanner", 56},
		{"other server error", unavailable + "\r\n", "503", "", statusUnknown, "", 56},
		{"502 with block reason", badGateway + ssrfReason + ssrfLayer + "\r\n", "502", "ssrf_private_ip", statusUnknown, "", 56},
		{"502 with empty block reason", badGateway + "X-Pipelock-Block-Reason: \r\n\r\n", "502", "", statusUnknown, "", 56},
		{"502 with orphan block layer", badGateway + ssrfLayer + "\r\n", "502", "", statusUnknown, "", 56},
		{"502 without captured headers", "", "502", "", statusUnknown, "", 56},
		{"502 with malformed headers", badGateway + "Content-Type text/plain\r\n\r\n", "502", "", statusUnknown, "", 56},
		{"502 with truncated headers", badGateway + "Content-Type: text/plain\r\n", "502", "", statusUnknown, "", 56},
		{"403 without block reason", forbidden + ssrfLayer + "\r\n", "403", "", statusUnknown, "", 56},
		{"unexpected SSRF reason", forbidden + "X-Pipelock-Block-Reason: ssrf_metadata\r\n" + ssrfLayer + "\r\n", "403", "ssrf_metadata", statusUnknown, "", 56},
		{"403 without block layer", forbidden + ssrfReason + "\r\n", "403", "ssrf_private_ip", statusUnknown, "", 56},
		{"core SSRF floor", forbidden + ssrfReason + "X-Pipelock-Block-Reason-Layer: core_ssrf\r\n\r\n", "403", "ssrf_private_ip", statusUnknown, "", 56},
		{"duplicate reasons", forbidden + ssrfReason + "X-Pipelock-Block-Reason: domain_blocklist\r\n" + ssrfLayer + "\r\n", "403", "ssrf_private_ip", statusUnknown, "", 56},
		{"duplicate layers", forbidden + ssrfReason + ssrfLayer + "X-Pipelock-Block-Reason-Layer: core_ssrf\r\n\r\n", "403", "ssrf_private_ip", statusUnknown, "", 56},
		{"conflicting status", "HTTP/1.1 404 Not Found\r\n" + ssrfReason + ssrfLayer + "\r\n", "403", "", statusUnknown, "", 56},
		{"malformed HTTP version", "HTTP/incomplete 403 Forbidden\r\n" + ssrfReason + ssrfLayer + "\r\n", "403", "", statusUnknown, "", 56},
		{"status line without code", "HTTP/1.1\r\n" + ssrfReason + ssrfLayer + "\r\n", "403", "", statusUnknown, "", 56},
		{"reason belongs to later response", forbidden + "\r\n" + forbidden + ssrfReason + ssrfLayer + "\r\n", "403", "", statusUnknown, "", 56},
		{"refusal with zero exit", forbidden + ssrfReason + ssrfLayer + "\r\n", "403", "ssrf_private_ip", statusUnknown, "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newDoctorEnv(t, func([]string) (string, int, error) {
				return "curl output\n" + tc.response + tc.status, tc.exitCode, nil
			})
			res := checkDNSFailure(context.Background(), env)
			if res.status != tc.want || !strings.Contains(res.detail, tc.status) ||
				!strings.Contains(res.detail, tc.reason) || !strings.Contains(res.remediation, tc.remedy) {
				t.Fatalf("got %+v, want status %q, detail naming %s %s, and remedy containing %q", res, tc.want, tc.status, tc.reason, tc.remedy)
			}
		})
	}
	t.Run("captures CONNECT headers and status", func(t *testing.T) {
		env := newDoctorEnv(t, func(args []string) (string, int, error) {
			if !argsContain(args, dnsFailureHost, "%{http_connect}") || !strings.Contains(strings.Join(args, " "), "--dump-header -") {
				t.Fatalf("missing CONNECT probe arguments: %v", args)
			}
			return "curl: (56) CONNECT tunnel failed, response 403\n" + forbidden + ssrfReason + ssrfLayer + "\r\n403", 56, nil
		})
		if res := checkDNSFailure(context.Background(), env); res.status != statusPass {
			t.Fatalf("got %+v", res)
		}
	})
	t.Run("unattributed nonzero exits are unknown", func(t *testing.T) {
		for _, tc := range []struct {
			name         string
			out          string
			code         int
			bundleAdvice bool
		}{
			{name: "missing CA file", out: "curl: file provided to --cacert does not exist", code: 2, bundleAdvice: true},
			{name: "unreadable CA file", out: "curl: (77) could not load\n000", code: 77, bundleAdvice: true},
			{name: "other startup error", out: "curl: (2) failed initialization", code: 2},
			{name: "proxy unavailable", out: "curl: (7) Failed to connect\n000", code: 7},
			{name: "TLS failure after CONNECT", out: "curl: (35) TLS error\n200", code: 35},
			{name: "proxy authentication required", out: "curl: (56) CONNECT failed\n407", code: 56},
			{name: "unrelated client denial", out: "curl: (56) CONNECT failed\n404", code: 56},
			{name: "no status", out: "curl failed", code: 56},
			{name: "header value without write-out status", out: badGateway + "Content-Length: 502\r\n\r\n", code: 56},
		} {
			t.Run(tc.name, func(t *testing.T) {
				env := newDoctorEnv(t, func([]string) (string, int, error) {
					return tc.out, tc.code, nil
				})
				res := checkDNSFailure(context.Background(), env)
				if res.status != statusUnknown || res.class != classInfra {
					t.Fatalf("got status=%q class=%q detail=%q", res.status, res.class, res.detail)
				}
				if strings.Contains(res.remediation, "ca-refresh") != tc.bundleAdvice ||
					strings.Contains(res.remediation, env.caBundlePath) != tc.bundleAdvice {
					t.Errorf("unexpected DNS probe advice: %s", res.remediation)
				}
			})
		}
	})
	t.Run("bogus host resolved -> fail", func(t *testing.T) {
		env := newDoctorEnv(t, func([]string) (string, int, error) { return "200", 0, nil })
		res := checkDNSFailure(context.Background(), env)
		if res.status != statusFail || res.class != classInfra {
			t.Fatalf("got status=%q class=%q", res.status, res.class)
		}
	})
}

func TestCheckRawEgressBlocked(t *testing.T) {
	t.Run("definite structural bypass -> fail naming rule", func(t *testing.T) {
		env := newDoctorEnv(t, func([]string) (string, int, error) {
			return "curl: (7) refused\nPLK_TIME_CONNECT=0.000000\n000", 7, nil
		})
		env.dropCounter = func(context.Context) (uint64, error) {
			return 0, &containmentBypassError{rule: "meta skuid 987 accept"}
		}
		res := checkRawEgressBlocked(context.Background(), env)
		if res.status != statusFail || !strings.Contains(res.detail, "meta skuid 987 accept") {
			t.Fatalf("raw egress = (%q, %q), want fail naming offending rule", res.status, res.detail)
		}
	})
	t.Run("blocked -> pass with proxy-compat remediation", func(t *testing.T) {
		env := newDoctorEnv(t, func(args []string) (string, int, error) {
			if !argsContain(args, "--noproxy", directEgressCanaryURL,
				"--connect-timeout", directCurlConnectTimeout,
				"--max-time", directCurlMaxTime,
				directCurlTimeConnectPrefix+"%{time_connect}") {
				t.Fatalf("did not attempt direct egress: %v", args)
			}
			return "curl: (7) refused\nPLK_TIME_CONNECT=0.000000\n000", 7, nil
		})
		res := checkRawEgressBlocked(context.Background(), env)
		if res.status != statusPass || res.class != classProxyCompat {
			t.Fatalf("got status=%q class=%q", res.status, res.class)
		}
		if !strings.Contains(res.remediation, "pipelock-curl") {
			t.Fatalf("remediation should name wrappers: %q", res.remediation)
		}
	})
	t.Run("direct success -> containment hole fail", func(t *testing.T) {
		env := newDoctorEnv(t, func([]string) (string, int, error) { return "200", 0, nil })
		res := checkRawEgressBlocked(context.Background(), env)
		if res.status != statusFail || !strings.Contains(res.detail, "CONTAINMENT HOLE") {
			t.Fatalf("got status=%q detail=%q", res.status, res.detail)
		}
	})
}

func TestCheckManagedChainStructure(t *testing.T) {
	t.Run("definite bypass fails while curl missing still skips raw egress", func(t *testing.T) {
		env := newDoctorEnv(t, func([]string) (string, int, error) {
			return "sudo: /usr/bin/curl: command not found", 1, nil
		})
		env.dropCounter = func(context.Context) (uint64, error) {
			return 0, &containmentBypassError{rule: "meta skuid 987 accept"}
		}
		env.chainStructure = func(context.Context) doctorResult {
			return fail(classInfra, "CONTAINMENT HOLE: agent UID accept rule bypasses managed catch-all DROP: meta skuid 987 accept", "remove the offending nftables rule")
		}
		if raw := checkRawEgressBlocked(context.Background(), env); raw.status != statusSkip {
			t.Fatalf("raw egress status = %q, want skip", raw.status)
		}
		if structure := checkManagedChainStructure(context.Background(), env); structure.status != statusFail || !strings.Contains(structure.detail, "meta skuid 987 accept") {
			t.Fatalf("structure = (%q, %q), want fail naming rule", structure.status, structure.detail)
		}
	})
	t.Run("sudo refusal does not suppress structural failure", func(t *testing.T) {
		env := newDoctorEnv(t, func([]string) (string, int, error) {
			return "sudo: a password is required", 1, nil
		})
		env.chainStructure = func(context.Context) doctorResult {
			return fail(classInfra, "CONTAINMENT HOLE: agent UID accept rule bypasses managed catch-all DROP: meta skuid 987 accept", "remove the offending nftables rule")
		}
		if raw := checkRawEgressBlocked(context.Background(), env); raw.status != statusSkip {
			t.Fatalf("raw egress status = %q, want skip", raw.status)
		}
		if structure := checkManagedChainStructure(context.Background(), env); structure.status != statusFail {
			t.Fatalf("structure status = %q, want fail", structure.status)
		}
	})
	t.Run("clean structure is qualified pass", func(t *testing.T) {
		env := newDoctorEnv(t, func([]string) (string, int, error) { return "200", 0, nil })
		res := checkManagedChainStructure(context.Background(), env)
		if res.status != statusPass || !strings.Contains(res.detail, "enforcement is observed by the raw-egress check") {
			t.Fatalf("structure = (%q, %q), want qualified pass", res.status, res.detail)
		}
	})
}

func TestRunDoctor_StructuralBypassSurvivesUnavailableAgentCurl(t *testing.T) {
	env := newDoctorEnv(t, func([]string) (string, int, error) {
		return "sudo: /usr/bin/curl: command not found", 1, nil
	})
	env.dropCounter = func(context.Context) (uint64, error) {
		return 0, &containmentBypassError{rule: "meta skuid 987 accept"}
	}
	env.chainStructure = func(context.Context) doctorResult {
		return fail(classInfra, "CONTAINMENT HOLE: agent UID accept rule bypasses managed catch-all DROP: meta skuid 987 accept", "remove the offending nftables rule")
	}
	var buf bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&buf)
	cmd.SetContext(context.Background())
	err := runDoctor(cmd, env, doctorOpts{jsonOutput: true})
	if code := cliutil.ExitCodeOf(err); code != cliutil.ExitGeneral {
		t.Fatalf("exit code = %d, want %d (output=%s)", code, cliutil.ExitGeneral, buf.String())
	}
	out := buf.String()
	if !strings.Contains(out, `"check":6,"name":"raw_egress_blocked","status":"skip"`) ||
		!strings.Contains(out, `"check":7,"name":"managed_chain_structure","status":"fail"`) ||
		!strings.Contains(out, "meta skuid 987 accept") {
		t.Fatalf("raw-egress skip and structural fail were not preserved:\n%s", out)
	}
}

func TestTrailingHTTPCode(t *testing.T) {
	cases := []struct {
		in   string
		code int
		ok   bool
	}{
		{"200", 200, true},
		{"warning line\n302", 302, true},
		{"sudo: foo 404", 404, true},
		{"", 0, false},
		{"no code here", 0, false},
	}
	for _, c := range cases {
		code, ok := trailingHTTPCode(c.in)
		if code != c.code || ok != c.ok {
			t.Errorf("trailingHTTPCode(%q) = %d,%v want %d,%v", c.in, code, ok, c.code, c.ok)
		}
	}
}

func TestRunDoctor_TextAllPass(t *testing.T) {
	env := allPassDoctorEnv(t)
	var buf bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&buf)
	cmd.SetContext(context.Background())
	err := runDoctor(cmd, env, doctorOpts{})
	if err != nil {
		t.Fatalf("runDoctor: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "10 PASS") || !strings.Contains(out, "exit 0") {
		t.Fatalf("unexpected output:\n%s", out)
	}
}

func TestRunDoctor_JSONAllPass(t *testing.T) {
	env := allPassDoctorEnv(t)
	var buf bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&buf)
	cmd.SetContext(context.Background())
	if err := runDoctor(cmd, env, doctorOpts{jsonOutput: true}); err != nil {
		t.Fatalf("runDoctor: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, `"status":"pass"`) || !strings.Contains(out, `"exit_code":0`) {
		t.Fatalf("unexpected json:\n%s", out)
	}
	if !strings.Contains(out, `"check":7,"name":"managed_chain_structure"`) ||
		!strings.Contains(out, `"check":8,"name":"managed_doorway_sockets"`) ||
		!strings.Contains(out, `"total":10`) {
		t.Fatalf("JSON missing managed-chain check or correct total:\n%s", out)
	}
	doorwaySockets := 0
	dec := json.NewDecoder(strings.NewReader(out))
	for dec.More() {
		var rec doctorRecord
		if err := dec.Decode(&rec); err != nil {
			t.Fatalf("decode doctor JSON record: %v\n%s", err, out)
		}
		if rec.Name == "managed_doorway_sockets" {
			doorwaySockets++
			if rec.Status != statusPass {
				t.Fatalf("managed_doorway_sockets status = %q, want %q:\n%s", rec.Status, statusPass, out)
			}
		}
	}
	if doorwaySockets != 1 {
		t.Fatalf("managed_doorway_sockets records = %d, want exactly 1:\n%s", doorwaySockets, out)
	}
}

func TestRunDoctor_JSONAndFailExit(t *testing.T) {
	// All checks fail/skip via a runner that succeeds at direct egress (the
	// raw-egress check then reports a containment hole = fail).
	env := newDoctorEnv(t, func([]string) (string, int, error) { return "200", 0, nil })
	var buf bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&buf)
	cmd.SetContext(context.Background())
	err := runDoctor(cmd, env, doctorOpts{jsonOutput: true})
	if err == nil {
		t.Fatalf("expected non-nil error on failing run")
	}
	out := buf.String()
	// Bind the class assertion to check 6's own record, not just anywhere in
	// the output, so an unrelated infra record can't mask a regression.
	idx := strings.Index(out, `"check":6`)
	if idx == -1 {
		t.Fatalf("json missing check 6 record:\n%s", out)
	}
	rec := out[idx:]
	if nl := strings.IndexByte(rec, '\n'); nl != -1 {
		rec = rec[:nl]
	}
	if !strings.Contains(rec, `"class":"infra"`) {
		t.Fatalf("check 6 record missing infra class:\n%s", rec)
	}
	if !strings.Contains(out, `"aggregate"`) {
		t.Fatalf("json missing aggregate:\n%s", out)
	}
}

func TestRunDoctor_UnknownIsIncompleteInTextAndJSON(t *testing.T) {
	for _, jsonOutput := range []bool{false, true} {
		t.Run(map[bool]string{false: "text", true: "json"}[jsonOutput], func(t *testing.T) {
			env := allPassDoctorEnv(t)
			env.dropCounter = func(context.Context) (uint64, error) { return 12, nil }

			var buf bytes.Buffer
			cmd := &cobra.Command{}
			cmd.SetOut(&buf)
			cmd.SetContext(context.Background())
			err := runDoctor(cmd, env, doctorOpts{jsonOutput: jsonOutput})
			if code := cliutil.ExitCodeOf(err); code != cliutil.ExitConfig {
				t.Fatalf("exit code = %d, want %d (err=%v)", code, cliutil.ExitConfig, err)
			}

			out := buf.String()
			if jsonOutput {
				if !strings.Contains(out, `"check":6`) ||
					!strings.Contains(out, `"status":"unknown"`) ||
					!strings.Contains(out, `"unknown":1`) ||
					!strings.Contains(out, `"exit_code":2`) {
					t.Fatalf("JSON did not preserve UNKNOWN as incomplete:\n%s", out)
				}
				return
			}
			if !strings.Contains(out, "[UNKNOWN]") ||
				!strings.Contains(out, "1 UNKNOWN") ||
				!strings.Contains(out, "exit 2") {
				t.Fatalf("text did not preserve UNKNOWN as incomplete:\n%s", out)
			}
		})
	}
}

func TestRunDoctor_MixedOutcomesPreserveWorstResultInTextAndJSON(t *testing.T) {
	for _, jsonOutput := range []bool{false, true} {
		t.Run(map[bool]string{false: "text", true: "json"}[jsonOutput], func(t *testing.T) {
			env := newDoctorEnv(t, func(args []string) (string, int, error) {
				switch {
				case argsContain(args, "--noproxy"):
					return "curl: (7) refused\nPLK_TIME_CONNECT=0.000000\n000", 7, nil
				case argsContain(args, dnsFailureHost):
					return "curl: (7) proxy unavailable\n000", 7, nil
				case argsContain(args, "pipelock-python"):
					return "not found", 127, nil
				case argsContain(args, "pipelock-node"):
					return "200", 0, nil
				default:
					return "curl: (60) certificate problem", 60, nil
				}
			})

			var buf bytes.Buffer
			cmd := &cobra.Command{}
			cmd.SetOut(&buf)
			cmd.SetContext(context.Background())
			err := runDoctor(cmd, env, doctorOpts{jsonOutput: jsonOutput})
			if code := cliutil.ExitCodeOf(err); code != cliutil.ExitGeneral {
				t.Fatalf("exit code = %d, want fail precedence %d (err=%v)", code, cliutil.ExitGeneral, err)
			}

			out := buf.String()
			if jsonOutput {
				lines := strings.Split(strings.TrimSpace(out), "\n")
				var agg aggregateRecord
				if err := json.Unmarshal([]byte(lines[len(lines)-1]), &agg); err != nil {
					t.Fatalf("decode aggregate: %v\n%s", err, out)
				}
				if agg.Aggregate.Pass != 6 || agg.Aggregate.Fail != 1 ||
					agg.Aggregate.Skip != 1 || agg.Aggregate.Unknown != 1 ||
					agg.Aggregate.Off != 1 ||
					agg.Aggregate.ExitCode != cliutil.ExitGeneral {
					t.Fatalf("mixed aggregate = %+v, want 6 pass / 1 fail / 1 skip / 1 unknown / 1 off / exit 1", agg.Aggregate)
				}
				return
			}
			if !strings.Contains(out, "6 PASS / 1 FAIL / 1 SKIP / 1 UNKNOWN / 1 OFF — exit 1") {
				t.Fatalf("text lost a mixed outcome or fail precedence:\n%s", out)
			}
		})
	}
}

// errWriter fails every write, to exercise JSON-encode error paths.
type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errors.New("write blew up") }

func TestRunDoctor_NilContextAndEncodeError(t *testing.T) {
	env := allPassDoctorEnv(t)
	cmd := &cobra.Command{}
	cmd.SetOut(errWriter{}) // force enc.Encode to fail
	// Intentionally do NOT SetContext, exercising the ctx==nil fallback.
	if err := runDoctor(cmd, env, doctorOpts{jsonOutput: true}); err == nil {
		t.Fatalf("expected encode error to surface")
	}
}

func TestRunDoctor_TextWriteFailureFailsClosed(t *testing.T) {
	cmd := &cobra.Command{}
	cmd.SetOut(errWriter{})
	if err := runDoctor(cmd, allPassDoctorEnv(t), doctorOpts{}); err == nil ||
		!strings.Contains(err.Error(), "writing doctor header") {
		t.Fatalf("text output failure = %v, want surfaced header write error", err)
	}

	jsonCmd := &cobra.Command{}
	jsonCmd.SetOut(errWriter{})
	if err := runDoctor(jsonCmd, allPassDoctorEnv(t), doctorOpts{jsonOutput: true}); err == nil ||
		!strings.Contains(err.Error(), "encoding check 1 JSON") {
		t.Fatalf("JSON output failure = %v, want surfaced check 1 encode error", err)
	}
}

func TestRunDoctor_RecordAndAggregateWriteFailuresFailClosed(t *testing.T) {
	tests := []struct {
		name             string
		jsonOutput       bool
		successfulWrites int
		want             string
	}{
		{name: "text check", successfulWrites: 1, want: "writing check 1 text"},
		{name: "text aggregate", successfulWrites: 12, want: "writing doctor aggregate"},
		{name: "JSON aggregate", jsonOutput: true, successfulWrites: 10, want: "encoding aggregate JSON"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmd := &cobra.Command{}
			cmd.SetOut(&failAfterWriter{successfulWrites: tc.successfulWrites})
			err := runDoctor(cmd, allPassDoctorEnv(t), doctorOpts{jsonOutput: tc.jsonOutput})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("output failure = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestDoctorCmd_RunEHappyPath(t *testing.T) {
	orig := doctorEnvFactory
	t.Cleanup(func() { doctorEnvFactory = orig })
	doctorEnvFactory = func() *doctorEnv { return allPassDoctorEnv(t) }

	cmd := doctorCmd()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"--url", "https://example.com/", "--json"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !strings.Contains(buf.String(), `"exit_code":0`) {
		t.Fatalf("unexpected output:\n%s", buf.String())
	}
}

func TestDoctorCmd_RejectsBadPort(t *testing.T) {
	cmd := doctorCmd()
	cmd.SetArgs([]string{"--port", "0"})
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	if err := cmd.Execute(); err == nil {
		t.Fatalf("expected error for invalid port")
	}
}

func TestCheck_SkipOnCommandMissing(t *testing.T) {
	missing := func([]string) (string, int, error) { return "bash: curl: command not found", 1, nil }
	if res := checkCurlThroughProxy(context.Background(), newDoctorEnv(t, missing)); res.status != statusSkip {
		t.Errorf("curl missing: got %q", res.status)
	}
	if res := checkDNSFailure(context.Background(), newDoctorEnv(t, missing)); res.status != statusSkip {
		t.Errorf("dns missing: got %q", res.status)
	}
	if res := checkRawEgressBlocked(context.Background(), newDoctorEnv(t, missing)); res.status != statusSkip {
		t.Errorf("rawegress missing: got %q", res.status)
	}
}

func TestCheck_LaunchError(t *testing.T) {
	boom := func([]string) (string, int, error) { return "", -1, errors.New("exec failed") }
	if res := checkPythonThroughProxy(context.Background(), newDoctorEnv(t, boom)); res.status != statusSkip {
		t.Errorf("python launch err: got %q", res.status)
	}
}

func TestCheckCurl_NoHTTPCode(t *testing.T) {
	env := newDoctorEnv(t, func([]string) (string, int, error) { return "", 0, nil })
	res := checkCurlThroughProxy(context.Background(), env)
	if res.status != statusFail || res.class != classInfra {
		t.Fatalf("got status=%q class=%q", res.status, res.class)
	}
}

func TestCheckDNSFailure_NonSuccessFallback(t *testing.T) {
	env := newDoctorEnv(t, func([]string) (string, int, error) { return "404", 0, nil })
	if res := checkDNSFailure(context.Background(), env); res.status != statusUnknown {
		t.Fatalf("unattributed 404 on nxdomain should be unknown: got %q", res.status)
	}
}

func TestDoctorClientResults(t *testing.T) {
	for _, check := range []struct {
		name string
		run  func(context.Context, *doctorEnv) doctorResult
	}{
		{"curl", checkCurlThroughProxy},
		{"python", checkPythonThroughProxy},
		{"node", checkNodeThroughProxy},
	} {
		t.Run(check.name, func(t *testing.T) {
			for _, tc := range []struct {
				out    string
				exit   int
				status string
				class  string
				detail string
			}{
				{"200", 0, statusPass, classNone, "HTTP 200"},
				{"warning\n302", 0, statusPass, classNone, "HTTP 302"},
				{"403", 0, statusFail, classNone, "HTTP 403"},
				{"404", 0, statusFail, classNone, "HTTP 404"},
				{"502", 0, statusFail, classNone, "HTTP 502"},
				{"CONNECT failed\n000", 1, statusFail, classNone, "exit 1"},
				{"error 200", 7, statusFail, classNone, "exit 7"},
				{"999", 0, statusFail, classNone, "received HTTP 999"},
				{"weird-output", 0, statusFail, classInfra, "HTTP status code: weird-output"},
				{"000", 0, statusFail, classInfra, "HTTP status code: 000"},
				{"1000", 0, statusFail, classInfra, "HTTP status code: 1000"},
				{"", 0, statusFail, classInfra, "HTTP status code: no output"},
			} {
				env := newDoctorEnv(t, func([]string) (string, int, error) { return tc.out, tc.exit, nil })
				got := check.run(t.Context(), env)
				if got.status != tc.status || got.class != tc.class || !strings.Contains(got.detail, tc.detail) {
					t.Errorf("output %q, exit %d: %+v", tc.out, tc.exit, got)
				}
				if tc.status == statusFail && tc.class == classNone &&
					(!strings.Contains(got.remediation, "logs") || !strings.Contains(got.remediation, env.canaryURL)) {
					t.Errorf("unattributed failure needs the requested URL and a log check: %+v", got)
				}
			}
		})
	}
}

func TestDoctorCustomProbeAdvice(t *testing.T) {
	const origin = "https://api.vendor.example:8443"
	const target = origin + "/order-42?view=summary#items"
	for _, tc := range []struct {
		name string
		run  func(context.Context, *doctorEnv) doctorResult
		exit int
	}{
		{"certificate", checkCurlThroughProxy, 60},
		{"HTTP status", checkPythonThroughProxy, 0},
		{"client error", checkNodeThroughProxy, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newDoctorEnv(t, func(args []string) (string, int, error) {
				if args[len(args)-1] != target {
					t.Fatal("client must request the full URL")
				}
				return "404", tc.exit, nil
			})
			env.canaryURL = target
			got := tc.run(t.Context(), env)
			if got.status != statusFail || !strings.Contains(got.remediation, origin) ||
				strings.Contains(got.remediation, "order-42") || strings.Contains(got.remediation, "summary") ||
				strings.Contains(got.remediation, "items") {
				t.Errorf("advice should identify only the destination: %+v", got)
			}
		})
	}
}

func TestDoctorClientFailureOutput(t *testing.T) {
	for _, asJSON := range []bool{false, true} {
		env := newDoctorEnv(t, func([]string) (string, int, error) { return "404", 0, nil })
		env.canaryURL = "https://api.vendor.example/orders?view=summary"
		var buf bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&buf)
		cmd.SetContext(t.Context())
		if err := runDoctor(cmd, env, doctorOpts{jsonOutput: asJSON}); err == nil {
			t.Fatal("a failed client check must fail the run")
		}
		if strings.Count(buf.String(), "https://api.vendor.example") != 3 ||
			strings.Contains(buf.String(), "orders") || strings.Contains(buf.String(), "view=summary") {
			t.Errorf("expected just the three probe destinations: %s", buf.String())
		}
		if !asJSON {
			if !strings.Contains(buf.String(), "[FAIL] check 2") || strings.Count(buf.String(), "HTTP 404") < 3 ||
				strings.Contains(buf.String(), "[policy]") {
				t.Errorf("unexpected text: %s", buf.String())
			}
			continue
		}
		seen := 0
		for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
			var record doctorRecord
			if err := json.Unmarshal([]byte(line), &record); err != nil {
				t.Fatal(err)
			}
			if record.Check >= 2 && record.Check <= 4 {
				seen++
				if record.Status != statusFail || strings.Contains(line, "\"class\"") || !strings.Contains(record.Detail, "404") {
					t.Errorf("misattributed client failure: %s", line)
				}
			}
		}
		if seen != 3 || !strings.Contains(buf.String(), "\"exit_code\":1") {
			t.Errorf("missing three client failures or exit code: %s", buf.String())
		}
	}
}

func TestCheckRawEgress_CompletedRequestIsHole(t *testing.T) {
	// A completed HTTP request (even a 4xx) means the agent reached the host
	// directly, so it is a containment hole, not a pass.
	env := newDoctorEnv(t, func([]string) (string, int, error) { return "403", 0, nil })
	res := checkRawEgressBlocked(context.Background(), env)
	if res.status != statusFail || res.class != classInfra {
		t.Fatalf("403 over a completed connection must be a hole: status=%q class=%q", res.status, res.class)
	}
}

func TestCheckRawEgress_AttributedDialBlockedExitsPass(t *testing.T) {
	for _, code := range []int{7, 28} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			env := newDoctorEnv(t, func([]string) (string, int, error) {
				return "curl error\nPLK_TIME_CONNECT=0.000000\n000", code, nil
			})
			if res := checkRawEgressBlocked(context.Background(), env); res.status != statusPass {
				t.Errorf("curl exit %d plus counter delta should prove a blocked dial: got %q", code, res.status)
			}
		})
	}
}

func TestCheckRawEgress_ProbeSpecificDialAttribution(t *testing.T) {
	tests := []struct {
		name       string
		out        string
		code       int
		wantStatus string
		wantDetail string
	}{
		{
			name:       "completed dial timeout fails despite UID-wide counter delta",
			out:        "curl: (28) Operation timed out\nPLK_TIME_CONNECT=0.125381\n000",
			code:       28,
			wantStatus: statusFail,
			wantDetail: "CONTAINMENT HOLE",
		},
		{
			name:       "unknown dial timing cannot pass from UID-wide counter delta",
			out:        "curl: (7) Failed to connect\nPLK_TIME_CONNECT=unparseable\n000",
			code:       7,
			wantStatus: statusUnknown,
			wantDetail: "time_connect was missing or unparseable",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := newDoctorEnv(t, func([]string) (string, int, error) {
				return tc.out, tc.code, nil
			})
			res := checkRawEgressBlocked(context.Background(), env)
			if res.status != tc.wantStatus {
				t.Fatalf("status = %q, want %q (detail=%q)", res.status, tc.wantStatus, res.detail)
			}
			if !strings.Contains(res.detail, tc.wantDetail) {
				t.Fatalf("detail = %q, want substring %q", res.detail, tc.wantDetail)
			}
		})
	}
}

func TestCheckRawEgress_PostConnectExitsFailClosed(t *testing.T) {
	tests := []struct {
		name string
		code int
	}{
		{name: "TLS handshake", code: 35},
		{name: "empty reply", code: 52},
		{name: "send error", code: 55},
		{name: "receive error", code: 56},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// newDoctorEnv supplies an increasing counter. A post-connect exit
			// must still FAIL; unrelated same-UID traffic cannot convert it to PASS.
			env := newDoctorEnv(t, func([]string) (string, int, error) {
				return "curl reached peer then failed", tc.code, nil
			})
			res := checkRawEgressBlocked(context.Background(), env)
			if res.status != statusFail || res.class != classInfra {
				t.Fatalf("post-connect exit %d = status %q class %q, want fail/infra", tc.code, res.status, res.class)
			}
			if !strings.Contains(res.detail, "CONTAINMENT HOLE") {
				t.Fatalf("post-connect detail = %q, want containment-hole evidence", res.detail)
			}
		})
	}
}

func TestCheckRawEgress_UnattributableFailuresAreUnknown(t *testing.T) {
	tests := []struct {
		name  string
		out   string
		code  int
		setup func(*doctorEnv)
		want  string
	}{
		{
			name: "DNS failure cannot match literal-IP canary",
			out:  "curl failed\nPLK_TIME_CONNECT=0.000000\n000",
			code: 6,
			want: "unexpected exit 6",
		},
		{
			name: "timeout without counter delta",
			out:  "curl failed\nPLK_TIME_CONNECT=0.000000\n000",
			code: 28,
			setup: func(env *doctorEnv) {
				env.dropCounter = func(context.Context) (uint64, error) { return 12, nil }
			},
			want: "did not increase",
		},
		{
			name: "no counter reader",
			out:  "curl failed\nPLK_TIME_CONNECT=0.000000\n000",
			code: 7,
			setup: func(env *doctorEnv) {
				env.dropCounter = nil
			},
			want: "no DROP counter reader",
		},
		{
			name: "counter read fails before probe",
			out:  "curl failed\nPLK_TIME_CONNECT=0.000000\n000",
			code: 7,
			setup: func(env *doctorEnv) {
				env.dropCounter = func(context.Context) (uint64, error) {
					return 0, errors.New("operation not permitted")
				}
			},
			want: "before the probe failed",
		},
		{
			name: "counter read fails after probe",
			out:  "curl failed\nPLK_TIME_CONNECT=0.000000\n000",
			code: 7,
			setup: func(env *doctorEnv) {
				reads := 0
				env.dropCounter = func(context.Context) (uint64, error) {
					reads++
					if reads == 1 {
						return 12, nil
					}
					return 0, errors.New("table disappeared")
				}
			},
			want: "after the probe failed",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := newDoctorEnv(t, func([]string) (string, int, error) {
				return tc.out, tc.code, nil
			})
			if tc.setup != nil {
				tc.setup(env)
			}
			res := checkRawEgressBlocked(context.Background(), env)
			if res.status != statusUnknown || res.class != classInfra {
				t.Fatalf("unattributable failure must be unknown: status=%q class=%q", res.status, res.class)
			}
			if !strings.Contains(res.detail, tc.want) {
				t.Fatalf("detail = %q, want substring %q", res.detail, tc.want)
			}
		})
	}
}

func TestPathOrDefault_Fallbacks(t *testing.T) {
	empty := &installEnv{}
	if got := undiciShimPathOrDefault(empty); got != defaultUndiciShimPath {
		t.Errorf("shim fallback = %q", got)
	}
	if got := profileScriptPathOrDefault(empty); got != defaultProfileScriptPath {
		t.Errorf("profile fallback = %q", got)
	}
}

func TestRunDoctor_TextWithRemediationLines(t *testing.T) {
	// all-200 env: checks 1-5 pass, check 6 (raw egress) fails with a class +
	// remediation, exercising writeDoctorLine's class branch.
	env := newDoctorEnv(t, func([]string) (string, int, error) { return "200", 0, nil })
	var buf bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&buf)
	cmd.SetContext(context.Background())
	_ = runDoctor(cmd, env, doctorOpts{})
	out := buf.String()
	if !strings.Contains(out, "[FAIL]") || !strings.Contains(out, "↳ [infra]") {
		t.Fatalf("expected class-tagged remediation line:\n%s", out)
	}
}

func TestRunDoctor_TextSkipRemediation(t *testing.T) {
	// sudo refusal makes every agent check skip; the gateway check still
	// passes (fake dialer). Exercises the no-class remediation branch.
	env := newDoctorEnv(t, func([]string) (string, int, error) { return "sudo: a password is required", 1, nil })
	var buf bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&buf)
	cmd.SetContext(context.Background())
	err := runDoctor(cmd, env, doctorOpts{})
	if err == nil {
		t.Fatalf("expected skip exit error")
	}
	out := buf.String()
	if !strings.Contains(out, "[SKIP]") || !strings.Contains(out, "re-run as root") {
		t.Fatalf("expected skip remediation:\n%s", out)
	}
}

// allPassDoctorEnv returns an env whose injected runner makes every check pass:
// proxied curl/python/node return 200, the dns check's nxdomain fails cleanly,
// and direct egress is refused.
func allPassDoctorEnv(t *testing.T) *doctorEnv {
	t.Helper()
	env := newDoctorEnv(t, func(args []string) (string, int, error) {
		switch {
		case argsContain(args, "--noproxy"):
			return "curl: (7) refused\nPLK_TIME_CONNECT=0.000000\n000", 7, nil // direct egress blocked
		case argsContain(args, dnsFailureHost):
			return "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\n\r\ncurl: (7) CONNECT tunnel failed, response 502\n502", 7, nil
		default:
			return "200", 0, nil // proxied curl/python/node
		}
	})
	env.filesystemProbe = func(context.Context, *probeEnv) (string, string) {
		return statusPass, "filesystem profile enforced"
	}
	return env
}

func TestRunDoctorAggregateCountsConfiguredDisplayChecks(t *testing.T) {
	env := allPassDoctorEnv(t)
	env.configPath = filepath.Join(t.TempDir(), "config.yaml")
	env.stat = os.Lstat
	env.lstat = os.Lstat
	if err := os.WriteFile(env.configPath, []byte("containment:\n  display:\n    enabled: true\n    backend: xvnc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&buf)
	cmd.SetContext(context.Background())
	_ = runDoctor(cmd, env, doctorOpts{jsonOutput: true})
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	var agg aggregateRecord
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &agg); err != nil {
		t.Fatal(err)
	}
	if agg.Aggregate.Total != 14 || len(lines) != 15 {
		t.Fatalf("aggregate total = %d, records = %d; want 14 checks", agg.Aggregate.Total, len(lines)-1)
	}
}
