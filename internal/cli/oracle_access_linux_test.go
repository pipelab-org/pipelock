// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/cli"
	"github.com/luckyPipewrench/pipelock/internal/testreceipt"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
	"golang.org/x/sys/unix"
)

func TestProbeUnixSocketLiveness(t *testing.T) {
	dir, err := os.MkdirTemp("", "plock-sock-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	// Missing path must fail.
	if err := probeUnixSocketLiveness(filepath.Join(dir, "missing.sock")); err == nil {
		t.Fatal("expected error for missing socket path")
	}

	// Live listener must succeed and close its connection promptly.
	livePath := filepath.Join(dir, "live.sock")
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", livePath)
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			closed <- acceptErr
			return
		}
		_, readErr := io.Copy(io.Discard, conn)
		_ = conn.Close()
		closed <- readErr
	}()
	if err := probeUnixSocketLiveness(livePath); err != nil {
		t.Fatalf("expected live socket probe to succeed, got: %v", err)
	}
	select {
	case readErr := <-closed:
		if readErr != nil {
			t.Fatalf("listener read after probe close: %v", readErr)
		}
	case <-time.After(testwait.Deadline(time.Second)):
		t.Fatal("probe did not close live socket connection before deadline")
	}
	_ = ln.Close()

	// Stale socket file left on disk without a listener must fail.
	stalePath := filepath.Join(dir, "stale.sock")
	staleLn, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", stalePath)
	if err != nil {
		t.Fatal(err)
	}
	unixLn, ok := staleLn.(*net.UnixListener)
	if !ok {
		t.Fatalf("expected *net.UnixListener, got %T", staleLn)
	}
	unixLn.SetUnlinkOnClose(false)
	if err := staleLn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := probeUnixSocketLiveness(stalePath); err == nil {
		t.Fatal("expected error for stale socket without a live listener")
	}
}

func TestObservedAccessExclusionsForHost(t *testing.T) {
	for _, tc := range []struct {
		name      string
		accessErr error
		dialErr   error
		want      bool
	}{
		{"live writable", nil, nil, true},
		{"stale socket", nil, os.ErrNotExist, false},
		{"missing", os.ErrNotExist, nil, false},
		{"denied", os.ErrPermission, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logged := false
			got := observedAccessExclusionsForHost(func(path string) error {
				if path != "/run/pipelock-contain-viewer/control.sock" {
					t.Fatalf("unexpected path: %s", path)
				}
				return tc.accessErr
			}, func(path string) error {
				if path != "/run/pipelock-contain-viewer/control.sock" {
					t.Fatalf("unexpected dial path: %s", path)
				}
				return tc.dialErr
			}, func(string, ...any) { logged = true })
			_, present := got["contain view"]
			if present != tc.want || logged != tc.want {
				t.Fatalf("present=%v logged=%v, want %v", present, logged, tc.want)
			}
		})
	}
}

// The command walk is split in half to stay under CI's time limit for one test.
func TestObservedV3AccessEven(t *testing.T) {
	checkObservedV3Access(t, func(index int) bool { return index%2 == 0 })
}

func TestObservedV3AccessOdd(t *testing.T) {
	checkObservedV3Access(t, func(index int) bool { return index%2 != 0 })
}

func checkObservedV3Access(t *testing.T, selected func(index int) bool) {
	t.Helper()
	root := cli.ExportRootCmd()
	_, _, enterpriseErr := root.Find([]string{"dashboard", "serve"})
	binary := buildAccessBinary(t, "pipelock", enterpriseErr == nil)
	testreceipt.RunObservedAccessOracle(t, testreceipt.AccessOracle{
		Root:     root,
		Select:   selected,
		MustOpen: []string{"posture emit", "verify-receipt", "mcp proxy", "run", "learn observe", "conductor fleet compare"},
		Runtimes: []string{"mcp proxy", "run", "learn observe"},
		Probes:   receiptCommandProbes(t, root),
		Inputs: map[string][]string{
			"init":           {"--output", "$config", "--scan-home", "$tmp", "--skip-canary", "--skip-validate"},
			"run":            {"--capture-output", "$tmp/capture", "--capture-duration", "100ms"},
			"mcp proxy":      {"--", "/bin/true"},
			"policy capture": {"--output", "$tmp/capture", "--duration", "100ms"},
			"exec":           {"--dry-run", "--", "/bin/true"},
			"guard":          {"--dry-run", "--", "/bin/true"},
			"sandbox":        {"--dry-run", "--", "/bin/true"},
		},
		Exclusions: observedAccessExclusionsForHost(
			func(path string) error { return unix.Access(path, unix.W_OK) },
			probeUnixSocketLiveness,
			t.Logf,
		),
		Invoke: func(t *testing.T, args []string, out io.Writer, dir string, existingProbe bool) int {
			t.Helper()
			if len(args) >= 2 && args[0] == "learn" && args[1] == "observe" {
				return executeReceiptProbe(t, args, out, time.Second)
			}
			if existingProbe {
				return executeReceiptProbe(t, args, out, 5*time.Second)
			}
			return testreceipt.ExecuteAccessBinary(t, binary, args, out, dir)
		},
	})
}

func probeUnixSocketLiveness(path string) error {
	dialer := net.Dialer{Timeout: 100 * time.Millisecond}
	conn, err := dialer.Dial("unix", path)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

func observedAccessExclusionsForHost(access func(string) error, dial func(string) error, logf func(string, ...any)) map[string]testreceipt.AccessOracleExclusion {
	exclusions := make(map[string]testreceipt.AccessOracleExclusion, len(observedAccessExclusions)+1)
	for name, exclusion := range observedAccessExclusions {
		exclusions[name] = exclusion
	}
	const viewerSocket = "/run/pipelock-contain-viewer/control.sock"
	if access(viewerSocket) == nil && dial(viewerSocket) == nil {
		exclusions["contain view"] = testreceipt.AccessOracleExclusion{Reason: "relays a live containment viewer socket and blocks until cancelled", Package: "internal/cli/contain", Test: "TestViewCommandDependencies"}
		logf("excluding contain view: live viewer control socket is writable and accepting connections")
	}
	return exclusions
}

var observedAccessExclusions = map[string]testreceipt.AccessOracleExclusion{
	"contain add-tool":         {Reason: "writes managed system tool configuration", Package: "internal/cli/contain", Test: "TestAddTool_RecordsTargetInToolsList"},
	"contain ca-refresh":       {Reason: "refreshes the managed system CA", Package: "internal/cli/contain", Test: "TestRunCARefresh_UsesContainManagedTLSCA"},
	"contain grant-workspace":  {Reason: "requires a managed mount namespace", Package: "internal/cli/contain", Test: "TestRunGrantWorkspace_RecordsMetadata"},
	"contain install":          {Reason: "installs system configuration and services", Package: "internal/cli/contain", Test: "TestRunInstall_ConfigPreflightRefusesBeforeServiceMutation"},
	"contain netns-forward":    {Reason: "requires a managed namespace listener", Package: "internal/cli/contain", Test: "TestNetnsForwardReportsReadyAfterBind"},
	"contain reload-nft-rules": {Reason: "replaces host nftables rules", Package: "internal/cli/contain", Test: "TestReloadNFTRulesReconcilesBeforeLoading"},
	"contain revoke-workspace": {Reason: "requires a managed mount namespace", Package: "internal/cli/contain", Test: "TestRunRevokeWorkspaceExecutesCommandsAndUpdatesInventory"},
	"contain rollback":         {Reason: "removes host containment installation", Package: "internal/cli/contain", Test: "TestRollback_RemovesToolsList"},
	"contain run":              {Reason: "needs root and managed identities before it calls posture.Emit", Package: "internal/posture", Test: "TestCollectFlightRecorderEvidenceRefusesReceiptProfile"},
	"contain upgrade":          {Reason: "replaces the installed binary and restarts host services", Package: "internal/cli/contain", Test: "TestUpgrade_UnsafeManagedConfigRefusesBeforeMutation"},
	"update":                   {Reason: "downloads a release and replaces the CLI", Package: "internal/cli/selfupdate", Test: "TestRunCommand_YesUpdateJSON"},
	"verify-install":           {Reason: "performs live installation network checks", Package: "internal/cli/diag", Test: "TestVerifyInstallCmd_AllPass"},
}

// buildAccessBinary builds the actual CLI for probes that cannot share Go
// process state with other tests.
func buildAccessBinary(t *testing.T, name string, enterprise bool) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	args := []string{"build", "-o", path}
	if enterprise {
		args = append(args, "-tags", "enterprise")
	}
	args = append(args, "./cmd/"+name)
	cmd := exec.CommandContext(t.Context(), "go", args...) // #nosec G204 -- Go build of a known repository command.
	cmd.Dir = accessBinaryRepoRoot(t)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", name, err, output)
	}
	return path
}

func accessBinaryRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("cannot locate repository root for access oracle")
		}
		dir = parent
	}
}
