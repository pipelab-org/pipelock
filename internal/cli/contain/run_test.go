// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/signedexport"

	"github.com/luckyPipewrench/pipelock/internal/config"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	posturepkg "github.com/luckyPipewrench/pipelock/internal/posture"
	"github.com/luckyPipewrench/pipelock/internal/posturebinding"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

func TestWarnCustomPostureOutput(t *testing.T) {
	t.Run("default output is silent", func(t *testing.T) {
		var stderr bytes.Buffer
		warnCustomPostureOutput(&stderr, defaultContainPostureDir,
			filepath.Join(defaultContainPostureDir, posturepkg.ProofFilename))
		if stderr.Len() != 0 {
			t.Fatalf("default posture output warned: %q", stderr.String())
		}
	})
	t.Run("custom output warns with the env var and resolved path", func(t *testing.T) {
		var stderr bytes.Buffer
		custom := "/custom/posture"
		proof := filepath.Join(custom, posturepkg.ProofFilename)
		warnCustomPostureOutput(&stderr, custom, proof)
		out := stderr.String()
		for _, want := range []string{"[WARN]", posturebinding.RuntimeProofEnv, proof, posturebinding.DefaultContainRunProofPath} {
			if !strings.Contains(out, want) {
				t.Fatalf("warning missing %q; got:\n%s", want, out)
			}
		}
	})
}

func TestContainRunPostureProofPath(t *testing.T) {
	t.Run("absolute output remains absolute", func(t *testing.T) {
		outDir := filepath.Join(t.TempDir(), "posture")
		got, err := containRunPostureProofPath(outDir)
		if err != nil {
			t.Fatalf("containRunPostureProofPath: %v", err)
		}
		want := filepath.Join(outDir, posturepkg.ProofFilename)
		if got != want {
			t.Fatalf("proof path = %q, want %q", got, want)
		}
	})

	t.Run("relative output resolves against cwd", func(t *testing.T) {
		cwd := t.TempDir()
		t.Chdir(cwd)
		got, err := containRunPostureProofPath("posture")
		if err != nil {
			t.Fatalf("containRunPostureProofPath: %v", err)
		}
		want := filepath.Join(cwd, "posture", posturepkg.ProofFilename)
		if got != want {
			t.Fatalf("proof path = %q, want %q", got, want)
		}
	})
}

func TestDefaultContainRunEnv_WiresRealOperations(t *testing.T) {
	env := defaultContainRunEnv()
	if env.probe == nil {
		t.Fatal("probe env is nil")
	}
	if env.launch == nil {
		t.Fatal("launcher is nil")
	}
	if env.emitPosture == nil {
		t.Fatal("posture emitter is nil")
	}
}

func TestRunCmd_RejectsInvalidPortBeforePrivilegeChecks(t *testing.T) {
	cmd := runCmd()
	cmd.SetIn(strings.NewReader(""))
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"--port", "0", "claude"})

	err := cmd.ExecuteContext(context.Background())
	if err == nil {
		t.Fatal("expected invalid port error")
	}
	if got := cliutil.ExitCodeOf(err); got != cliutil.ExitConfig {
		t.Fatalf("exit code = %d, want %d", got, cliutil.ExitConfig)
	}
	if !strings.Contains(err.Error(), "port") {
		t.Fatalf("error = %v, want port validation failure", err)
	}
}

func TestRunCmd_RejectsMissingToolArg(t *testing.T) {
	cmd := runCmd()
	cmd.SetIn(strings.NewReader(""))
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(nil)

	err := cmd.ExecuteContext(context.Background())
	if err == nil {
		t.Fatal("expected missing tool argument error")
	}
	if !strings.Contains(err.Error(), "usage: pipelock contain run") {
		t.Fatalf("error = %v, want usage error", err)
	}
}

func TestRunContainRun_VerifiesEmitsPostureThenLaunches(t *testing.T) {
	env := allPassEnv(t)
	var launched []string
	var postureConfig, postureOutput string
	runEnv := containRunEnv{
		probe:      env,
		loadConfig: func(f string) (*config.Config, error) { postureConfig = f; return config.Defaults(), nil },
		launch: func(_ context.Context, _ *probeEnv, args []string, _ io.Reader, _ io.Writer, _ io.Writer) error {
			launched = append([]string(nil), args...)
			return nil
		},
		emitPosture: func(_ *config.Config, _ ed25519.PrivateKey, outputDir string, probe *probeEnv, postureArgs []string) (postureEmission, error) {
			postureOutput = outputDir
			if probe != env {
				t.Fatal("posture emitter did not receive probe env")
			}
			if got, want := strings.Join(postureArgs, " "), "claude --help"; got != want {
				t.Fatalf("posture args = %q, want %q", got, want)
			}
			return postureEmission{path: outputDir + "/proof.json"}, nil
		},
	}
	var out bytes.Buffer
	opts := containRunOptions{configFile: "/etc/pipelock/pipelock.yaml", postureOutput: "/var/lib/pipelock/contain/posture"}
	if err := runContainRun(context.Background(), strings.NewReader(""), &out, io.Discard, runEnv, opts, []string{"claude", "--help"}); err != nil {
		t.Fatalf("runContainRun: %v\nout:\n%s", err, out.String())
	}
	if got, want := strings.Join(launched, " "), "claude --help"; got != want {
		t.Fatalf("launched args = %q, want %q", got, want)
	}
	if postureConfig != opts.configFile || postureOutput != opts.postureOutput {
		t.Fatalf("posture args = %q %q", postureConfig, postureOutput)
	}
	if !strings.Contains(out.String(), "signed posture capsule") {
		t.Fatalf("output missing posture line:\n%s", out.String())
	}
}

func TestRunContainRun_RelativePostureOutputExportsAbsoluteProofPath(t *testing.T) {
	cwd := t.TempDir()
	t.Chdir(cwd)

	env := allPassEnv(t)
	opts := containRunOptions{
		configFile:    "/etc/pipelock/pipelock.yaml",
		postureOutput: "relative-posture",
	}
	wantProof := filepath.Join(cwd, opts.postureOutput, posturepkg.ProofFilename)
	var launchProof string
	runEnv := containRunEnv{
		probe:      env,
		loadConfig: func(string) (*config.Config, error) { return config.Defaults(), nil },
		launch: func(_ context.Context, probe *probeEnv, _ []string, _ io.Reader, _ io.Writer, _ io.Writer) error {
			launchProof = probe.postureProofPath
			return nil
		},
		emitPosture: func(_ *config.Config, _ ed25519.PrivateKey, outputDir string, probe *probeEnv, postureArgs []string) (postureEmission, error) {
			if outputDir != opts.postureOutput {
				t.Fatalf("posture output = %q, want %q", outputDir, opts.postureOutput)
			}
			if probe.postureProofPath != wantProof {
				t.Fatalf("probe posture proof path = %q, want absolute %q", probe.postureProofPath, wantProof)
			}
			launch, err := containRunLaunchEvidence(probe, postureArgs)
			if err != nil {
				t.Fatalf("containRunLaunchEvidence: %v", err)
			}
			wantEnv := containLaunchEnv(testAgentUser, "/home/"+testAgentUser, env.port, wantProof, "")
			wantHash, err := stringSliceSHA256(wantEnv)
			if err != nil {
				t.Fatalf("hash wanted env: %v", err)
			}
			if launch.EnvSHA256 != wantHash {
				t.Fatalf("launch EnvSHA256 = %q, want hash of absolute proof env %q", launch.EnvSHA256, wantHash)
			}
			foundName := false
			for _, name := range launch.EnvVars {
				if name == posturebinding.RuntimeProofEnv {
					foundName = true
					break
				}
			}
			if !foundName {
				t.Fatalf("launch env vars missing %s: %v", posturebinding.RuntimeProofEnv, launch.EnvVars)
			}
			return postureEmission{path: filepath.Join(outputDir, posturepkg.ProofFilename)}, nil
		},
	}
	var stderr bytes.Buffer
	if err := runContainRun(context.Background(), strings.NewReader(""), io.Discard, &stderr, runEnv, opts, []string{"claude"}); err != nil {
		t.Fatalf("runContainRun: %v", err)
	}
	if launchProof != wantProof {
		t.Fatalf("launch posture proof path = %q, want absolute %q", launchProof, wantProof)
	}
	if !strings.Contains(stderr.String(), posturebinding.RuntimeProofEnv+"="+wantProof) {
		t.Fatalf("warning did not carry absolute proof env path %q:\n%s", wantProof, stderr.String())
	}
}

func TestRunContainRun_RejectsIncompleteEnvironment(t *testing.T) {
	tests := []struct {
		name string
		env  containRunEnv
		args []string
		want string
	}{
		{
			name: "missing probe",
			env: containRunEnv{
				launch: func(context.Context, *probeEnv, []string, io.Reader, io.Writer, io.Writer) error { return nil },
				emitPosture: func(*config.Config, ed25519.PrivateKey, string, *probeEnv, []string) (postureEmission, error) {
					return postureEmission{path: "/unused"}, nil
				},
			},
			args: []string{"claude"},
			want: "preflight environment is missing",
		},
		{
			name: "missing launcher",
			env: containRunEnv{
				probe: allPassEnv(t),
				emitPosture: func(*config.Config, ed25519.PrivateKey, string, *probeEnv, []string) (postureEmission, error) {
					return postureEmission{path: "/unused"}, nil
				},
			},
			args: []string{"claude"},
			want: "launcher is unavailable",
		},
		{
			name: "missing posture emitter",
			env: containRunEnv{
				probe:  allPassEnv(t),
				launch: func(context.Context, *probeEnv, []string, io.Reader, io.Writer, io.Writer) error { return nil },
			},
			args: []string{"claude"},
			want: "posture emitter is unavailable",
		},
		{
			name: "missing args",
			env: containRunEnv{
				probe:  allPassEnv(t),
				launch: func(context.Context, *probeEnv, []string, io.Reader, io.Writer, io.Writer) error { return nil },
				emitPosture: func(*config.Config, ed25519.PrivateKey, string, *probeEnv, []string) (postureEmission, error) {
					return postureEmission{path: "/unused"}, nil
				},
			},
			want: "usage: pipelock contain run",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var nilCtx context.Context
			err := runContainRun(nilCtx, nil, io.Discard, io.Discard, tt.env, containRunOptions{}, tt.args)
			if err == nil {
				t.Fatal("expected configuration error")
			}
			if got := cliutil.ExitCodeOf(err); got != cliutil.ExitConfig {
				t.Fatalf("exit code = %d, want %d", got, cliutil.ExitConfig)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestRunContainRun_FailsClosedBeforeLaunchWhenPreflightFails(t *testing.T) {
	env := allPassEnv(t)
	env.runCmd = func(_ context.Context, name string, args ...string) (string, int, error) {
		if name == testSudoCmd && containsArg(args, testAgentUser) && containsArg(args, curlPath) {
			return "200", 0, nil
		}
		return defaultRunForAllPass(name, args)
	}
	var launched bool
	runEnv := containRunEnv{
		probe: env,
		launch: func(context.Context, *probeEnv, []string, io.Reader, io.Writer, io.Writer) error {
			launched = true
			return nil
		},
		emitPosture: func(*config.Config, ed25519.PrivateKey, string, *probeEnv, []string) (postureEmission, error) {
			return postureEmission{path: "/unused"}, nil
		},
	}
	err := runContainRun(context.Background(), nil, io.Discard, io.Discard, runEnv, containRunOptions{}, []string{"claude"})
	if err == nil || !strings.Contains(err.Error(), "cc_agent_egress_denied") {
		t.Fatalf("err = %v, want direct-egress preflight failure", err)
	}
	if launched {
		t.Fatal("launcher ran after failed preflight")
	}
}

func TestRunContainRun_FailsClosedWhenAgentCanSudoBackOut(t *testing.T) {
	env := allPassEnv(t)
	env.runCmd = func(_ context.Context, name string, args ...string) (string, int, error) {
		if name == testSudoCmd && containsArg(args, testAgentUser) && containsArg(args, "true") {
			return "", 0, nil
		}
		return defaultRunForAllPass(name, args)
	}
	runEnv := containRunEnv{
		probe:  env,
		launch: func(context.Context, *probeEnv, []string, io.Reader, io.Writer, io.Writer) error { return nil },
		emitPosture: func(*config.Config, ed25519.PrivateKey, string, *probeEnv, []string) (postureEmission, error) {
			return postureEmission{path: "/unused"}, nil
		},
	}
	err := runContainRun(context.Background(), nil, io.Discard, io.Discard, runEnv, containRunOptions{}, []string{"claude"})
	if err == nil || !strings.Contains(err.Error(), containRunPrivilegeProbe) {
		t.Fatalf("err = %v, want privilege escape preflight failure", err)
	}
}

func TestRunContainRun_PostureFailureStopsLaunch(t *testing.T) {
	var launched bool
	runEnv := containRunEnv{
		probe:      allPassEnv(t),
		loadConfig: func(string) (*config.Config, error) { return config.Defaults(), nil },
		launch: func(context.Context, *probeEnv, []string, io.Reader, io.Writer, io.Writer) error {
			launched = true
			return nil
		},
		emitPosture: func(*config.Config, ed25519.PrivateKey, string, *probeEnv, []string) (postureEmission, error) {
			return postureEmission{}, errors.New("signing key missing")
		},
	}
	err := runContainRun(context.Background(), nil, io.Discard, io.Discard, runEnv, containRunOptions{}, []string{"claude"})
	if err == nil || !strings.Contains(err.Error(), "posture capsule") {
		t.Fatalf("err = %v, want posture failure", err)
	}
	if launched {
		t.Fatal("launcher ran after posture failure")
	}
}

func TestRunContainRun_UnregisteredToolStopsBeforePosture(t *testing.T) {
	var posture bool
	runEnv := containRunEnv{
		probe:  allPassEnv(t),
		launch: func(context.Context, *probeEnv, []string, io.Reader, io.Writer, io.Writer) error { return nil },
		emitPosture: func(*config.Config, ed25519.PrivateKey, string, *probeEnv, []string) (postureEmission, error) {
			posture = true
			return postureEmission{path: "/unused"}, nil
		},
	}
	err := runContainRun(context.Background(), nil, io.Discard, io.Discard, runEnv, containRunOptions{}, []string{"notregistered"})
	if err == nil || !strings.Contains(err.Error(), "requested_tool_registered") {
		t.Fatalf("err = %v, want requested tool registration failure", err)
	}
	if posture {
		t.Fatal("posture emitted for unregistered tool")
	}
}

func TestParseAgentGIDs(t *testing.T) {
	// Primary first, supplementary preserved, duplicate primary dropped.
	got, err := parseAgentGIDs([]string{"966", "1001", "966"}, 966)
	if err != nil {
		t.Fatalf("parseAgentGIDs: %v", err)
	}
	if want := []uint32{966, 1001}; !equalGIDs(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	// Primary is injected even when GroupIds omits it.
	got, err = parseAgentGIDs([]string{"1001"}, 966)
	if err != nil {
		t.Fatalf("parseAgentGIDs: %v", err)
	}
	if want := []uint32{966, 1001}; !equalGIDs(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	// The caller's root group (0) is never auto-added.
	got, err = parseAgentGIDs([]string{"966"}, 966)
	if err != nil {
		t.Fatalf("parseAgentGIDs: %v", err)
	}
	for _, g := range got {
		if g == 0 {
			t.Fatalf("group set %v must not include root group 0", got)
		}
	}

	// A non-numeric id fails closed rather than silently dropping a group.
	if _, err := parseAgentGIDs([]string{"abc"}, 966); err == nil {
		t.Fatal("expected error on non-numeric group id")
	}

	// Any root group membership fails closed; a contained launch must not
	// normalize a misconfigured agent account into a root-group process.
	if _, err := parseAgentGIDs([]string{"0"}, 966); err == nil {
		t.Fatal("expected error on supplementary root group")
	}
	if _, err := parseAgentGIDs([]string{"966"}, 0); err == nil {
		t.Fatal("expected error on primary root group")
	}
}

func equalGIDs(a, b []uint32) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestRunContainRun_RejectsInvalidToolName(t *testing.T) {
	runEnv := containRunEnv{
		probe:  allPassEnv(t),
		launch: func(context.Context, *probeEnv, []string, io.Reader, io.Writer, io.Writer) error { return nil },
		emitPosture: func(*config.Config, ed25519.PrivateKey, string, *probeEnv, []string) (postureEmission, error) {
			return postureEmission{path: "/unused"}, nil
		},
	}
	err := runContainRun(context.Background(), nil, io.Discard, io.Discard, runEnv, containRunOptions{}, []string{"../claude"})
	if err == nil || !strings.Contains(err.Error(), "invalid tool name") {
		t.Fatalf("err = %v, want invalid tool name", err)
	}
}

func TestProbeAgentPrivilegeEscapeDenied_FailPaths(t *testing.T) {
	tests := []struct {
		name   string
		runCmd runCommand
		want   string
	}{
		{
			name: "sudo canary cannot run",
			runCmd: func(context.Context, string, ...string) (string, int, error) {
				return "", -1, errors.New("sudo unavailable")
			},
			want: "could not run",
		},
		{
			name: "agent user missing",
			runCmd: func(context.Context, string, ...string) (string, int, error) {
				return "sudo: unknown user pipelock-agent", 1, nil
			},
			want: "user not present",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := allPassEnv(t)
			env.runCmd = tt.runCmd

			status, detail := probeAgentPrivilegeEscapeDenied(context.Background(), env)
			if status != statusFail {
				t.Fatalf("status = %s, want %s (%s)", status, statusFail, detail)
			}
			if !strings.Contains(detail, tt.want) {
				t.Fatalf("detail = %q, want %q", detail, tt.want)
			}
		})
	}
}

func TestProbeRequestedToolRegistered_FailureDetails(t *testing.T) {
	tests := []struct {
		name string
		read func(string) ([]byte, error)
		want string
	}{
		{
			name: "read failure",
			read: func(string) ([]byte, error) {
				return nil, errors.New("permission denied")
			},
			want: "read ",
		},
		{
			name: "parse failure",
			read: func(string) ([]byte, error) {
				return []byte("malformed-entry\n"), nil
			},
			want: "parse ",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := allPassEnv(t)
			env.readFile = tt.read

			_, status, detail := probeRequestedToolRegistered(env, "claude")
			if status != statusFail {
				t.Fatalf("status = %s, want %s (%s)", status, statusFail, detail)
			}
			if !strings.Contains(detail, tt.want) {
				t.Fatalf("detail = %q, want %q", detail, tt.want)
			}
		})
	}
}

func TestEmitContainRunPosture_WritesSignedProof(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "flight-recorder.key")
	if err := signing.SavePrivateKey(priv, keyPath); err != nil {
		t.Fatalf("signing.SavePrivateKey: %v", err)
	}
	cfgPath := filepath.Join(dir, "pipelock.yaml")
	cfg := "mode: balanced\nflight_recorder:\n  enabled: false\n  signing_key_path: " + keyPath + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	outDir := filepath.Join(dir, "posture")
	env := allPassEnv(t)
	cfgLoaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	emission, err := emitContainRunPosture(cfgLoaded, nil, outDir, env, []string{"claude", "--help"})
	if err != nil {
		t.Fatalf("emitContainRunPosture: %v", err)
	}
	if emission.path != filepath.Join(outDir, "proof.json") {
		t.Fatalf("proof path = %q, want %q", emission.path, filepath.Join(outDir, "proof.json"))
	}
	data, err := os.ReadFile(filepath.Clean(emission.path))
	if err != nil {
		t.Fatalf("read proof: %v", err)
	}
	if !bytes.Contains(data, []byte(`"signature"`)) {
		t.Fatalf("proof missing signature: %s", data)
	}
	sum := sha256.Sum256(data)
	if got, want := emission.capsuleSHA256, hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("capsule hash = %q, want hash of written proof %q", got, want)
	}
	var capsule posturepkg.Capsule
	if err := json.Unmarshal(data, &capsule); err != nil {
		t.Fatalf("unmarshal proof: %v", err)
	}
	if capsule.Evidence.ContainLaunch == nil {
		t.Fatalf("proof missing signed contain launch evidence: %s", data)
	}
	if capsule.Evidence.Containment == nil {
		t.Fatalf("proof missing signed containment evidence: %s", data)
	}
	if capsule.Evidence.Containment.KernelRuleHash == "" {
		t.Fatalf("proof containment evidence missing kernel rule hash: %+v", capsule.Evidence.Containment)
	}
	rules := renderNFTRules(1000, 988, 987, env.port, env.nftTable, env.nftChain)
	expectedRuleHash := sha256.Sum256([]byte(rules))
	if got, want := capsule.Evidence.Containment.KernelRuleHash, hex.EncodeToString(expectedRuleHash[:]); got != want {
		t.Fatalf("kernel rule hash = %q, want %q", got, want)
	}
	launch := capsule.Evidence.ContainLaunch
	if launch.Tool != "claude" || launch.CWD != "/home/"+testAgentUser || launch.Argc != 2 {
		t.Fatalf("launch evidence = %+v, want claude argc=2 cwd=/home/%s", launch, testAgentUser)
	}
	if got, want := strings.Join(launch.TargetGroups, ","), "987,1001"; got != want {
		t.Fatalf("target groups = %q, want %q", got, want)
	}
	if launch.ArgvSHA256 == "" || launch.EnvSHA256 == "" {
		t.Fatalf("launch evidence missing privacy-preserving hashes: %+v", launch)
	}
	cfgLoaded.Containment.PostureMLDSAKeyFile = filepath.Join(dir, "missing.key")
	if _, err := emitContainRunPosture(cfgLoaded, nil, outDir, env, []string{"claude"}); err == nil || !strings.Contains(err.Error(), "read ML-DSA-87 key") {
		t.Fatalf("missing ML-DSA key: %v", err)
	}
	cfgLoaded.Containment.PostureMLDSAKeyFile = filepath.Join(dir, "posture.key")
	pin, err := pqsig.GenerateKeyFile(cfgLoaded.Containment.PostureMLDSAKeyFile, string(signedexport.Posture))
	if err != nil {
		t.Fatal(err)
	}
	emission, err = emitContainRunPosture(cfgLoaded, nil, outDir, env, []string{"claude"})
	if err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(filepath.Clean(emission.path))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signedexport.Posture.Verify(emission.path, data, pin); err != nil {
		t.Fatal(err)
	}
}

func TestEmitContainRunPostureRejectsCompanionKeyPaths(t *testing.T) {
	env := allPassEnv(t)
	base := t.TempDir()
	classical := filepath.Join(base, "receipt.key")
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := signing.SavePrivateKey(priv, classical); err != nil {
		t.Fatal(err)
	}
	_ = pub
	cfg := config.Defaults()
	cfg.FlightRecorder.SigningKeyPath = classical
	var probed string
	env.runCmd = func(_ context.Context, name string, args ...string) (string, int, error) {
		if name == "sudo" && containsArg(args, "-r") {
			for i, arg := range args {
				if arg == "-r" && i+1 < len(args) {
					probed = args[i+1]
				}
			}
			return "", agentPathDenied, nil
		}
		if name == "sudo" && containsArg(args, "-e") {
			return "", 0, nil
		}
		return "", 0, nil
	}
	companion := filepath.Join(base, "posture.key")
	if _, err := pqsig.GenerateKeyFile(companion, string(signedexport.Posture)); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		path string
		env  *probeEnv
		want string
	}{
		{name: "relative", path: "posture.key", env: env, want: "absolute"},
		{name: "different directory", path: filepath.Join(t.TempDir(), "posture.key"), env: env, want: "beside"},
		{name: "classical key path", path: classical, env: env, want: "separate"},
		{name: "unavailable probe", path: companion, env: &probeEnv{agentUserName: env.agentUserName}, want: "unavailable"},
		{name: "agent-readable", path: companion, env: env, want: "could forge"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			probed = ""
			local := *cfg
			local.Containment.PostureMLDSAKeyFile = tc.path
			use := tc.env
			if tc.name == "agent-readable" {
				readable := *env
				readable.runCmd = func(_ context.Context, name string, args ...string) (string, int, error) {
					if name == "sudo" && containsArg(args, "-r") {
						var target string
						for i, arg := range args {
							if arg == "-r" && i+1 < len(args) {
								target = args[i+1]
								probed = target
							}
						}
						if target == companion {
							return "", 0, nil
						}
						return "", agentPathDenied, nil
					}
					return "", 0, nil
				}
				use = &readable
			}
			out := t.TempDir()
			_, err := emitContainRunPosture(&local, priv, out, use, []string{"claude"})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
			if entries, readErr := os.ReadDir(out); readErr != nil || len(entries) != 0 {
				t.Fatalf("refusal wrote %v (%v)", entries, readErr)
			}
			if tc.name == "agent-readable" && probed != companion {
				t.Fatalf("probe path = %q, want %q", probed, companion)
			}
		})
	}
}

func TestEmitContainRunPostureRejectsAgentReadableSigningKey(t *testing.T) {
	env := allPassEnv(t)
	baseRun := env.runCmd
	env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
		if name == "sudo" && containsArg(args, "pipelock-access") && containsArg(args, "-r") {
			return "", 0, nil
		}
		return baseRun(ctx, name, args...)
	}
	cfg := config.Defaults()
	cfg.FlightRecorder.SigningKeyPath = "/agent-readable/receipt.key"
	_, err := emitContainRunPosture(cfg, nil, t.TempDir(), env, []string{"claude"})
	if err == nil || !strings.Contains(err.Error(), "could forge its own containment evidence") {
		t.Fatalf("error = %v, want readable-key refusal", err)
	}
}

func TestContainRunContainmentEvidence_RejectsProbeFailures(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*probeEnv)
		want   string
	}{
		{
			name: "nft boundary fails",
			mutate: func(env *probeEnv) {
				env.runCmd = func(_ context.Context, name string, args ...string) (string, int, error) {
					if name == testNFT {
						return "table missing", 1, nil
					}
					return defaultRunForAllPass(name, args)
				}
			},
			want: "nft boundary probe did not pass: fail",
		},
		{
			name: "direct egress succeeds",
			mutate: func(env *probeEnv) {
				env.runCmd = func(_ context.Context, name string, args ...string) (string, int, error) {
					if name == testSudoCmd && containsArg(args, testAgentUser) {
						return "200", 0, nil
					}
					return defaultRunForAllPass(name, args)
				}
			},
			want: "direct-egress probe did not pass: fail",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := allPassEnv(t)
			tt.mutate(env)

			_, err := containRunContainmentEvidence(env, "987")
			if err == nil {
				t.Fatal("expected containment evidence error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestContainRunContainmentEvidence_RejectsMissingRuleHash(t *testing.T) {
	env := allPassEnv(t)
	env.nftRulesPath = ""

	_, err := containRunContainmentEvidence(env, "987")
	if err == nil {
		t.Fatal("expected containment evidence error")
	}
	if !strings.Contains(err.Error(), "nftables rules path is required") {
		t.Fatalf("error = %v, want missing rules path", err)
	}
}

func TestContainRunLaunchEvidence_RejectsInvalidUID(t *testing.T) {
	tests := []struct {
		name string
		uid  string
		want string
	}{
		{name: "malformed uid", uid: "not-a-uid", want: "parse uid"},
		{name: "root uid", uid: "0", want: "resolves to uid 0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := allPassEnv(t)
			origLookup := env.lookupUser
			env.lookupUser = func(name string) (*user.User, error) {
				u, err := origLookup(name)
				if err != nil {
					return nil, err
				}
				if name == testAgentUser {
					clone := *u
					clone.Uid = tt.uid
					return &clone, nil
				}
				return u, nil
			}

			_, err := containRunLaunchEvidence(env, []string{"claude"})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestEmitContainRunPosture_EmitFailure(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "pipelock.yaml")
	if err := os.WriteFile(cfgPath, []byte("mode: balanced\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfgLoaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	_, err = emitContainRunPosture(cfgLoaded, nil, t.TempDir(), allPassEnv(t), []string{"claude"})
	if err == nil {
		t.Fatal("expected posture emit error")
	}
	if !strings.Contains(err.Error(), "flight_recorder.signing_key_path") {
		t.Fatalf("error = %v, want missing signing key path", err)
	}
}

func TestEmitContainRunPosture_WriteFailure(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "flight-recorder.key")
	if err := signing.SavePrivateKey(priv, keyPath); err != nil {
		t.Fatalf("signing.SavePrivateKey: %v", err)
	}
	cfgPath := filepath.Join(dir, "pipelock.yaml")
	cfg := "mode: balanced\nflight_recorder:\n  enabled: false\n  signing_key_path: " + keyPath + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	outputPath := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(outputPath, []byte("occupied"), 0o600); err != nil {
		t.Fatalf("write output file: %v", err)
	}

	cfgLoaded, loadErr := config.Load(cfgPath)
	if loadErr != nil {
		t.Fatalf("config.Load: %v", loadErr)
	}
	_, err = emitContainRunPosture(cfgLoaded, nil, outputPath, allPassEnv(t), []string{"claude"})
	if err == nil {
		t.Fatal("expected proof write error")
	}
	if !strings.Contains(err.Error(), "create output directory") {
		t.Fatalf("error = %v, want output directory context", err)
	}
}
