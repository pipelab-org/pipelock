// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
)

func TestInstallDoesNotGrantLogReadImplicitly(t *testing.T) {
	for _, tc := range []struct {
		name          string
		prior, active bool
	}{
		{name: "new operator"},
		{name: "repair with old log grant", prior: true, active: true},
		{name: "retained inventory after removal", prior: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.prior && !tc.active && runtime.GOOS != "linux" {
				t.Skip("retained-inventory ACL snapshot requires Linux")
			}
			env, runner, _ := newFakeEnv(t)
			if tc.prior {
				previous := evidenceACLInventory{Operator: env.operatorUser, Dirs: []string{env.logsDir(), env.recorderDir()}}
				if err := writeEvidenceACLInventory(env, previous); err != nil {
					t.Fatal(err)
				}
			}
			if tc.active {
				priorEvidenceTraversal(env, runner)
			}
			grant := stepGrantEvidenceACLs()
			if _, err := grant.apply(t.Context(), env); err != nil {
				t.Fatal(err)
			}
			inv, err := loadEvidenceACLInventory(env)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(inv.Dirs, env.recorderDir()) || inv.Operator != env.operatorUser {
				t.Fatalf("recorder grant lost: %+v", inv)
			}
			if tc.active && !slices.Contains(inv.Dirs, env.logsDir()) {
				t.Error("repair forgot the prior log grant needed for removal")
			}
			if !tc.prior && slices.Contains(inv.Dirs, env.logsDir()) {
				t.Error("fresh install recorded a log grant without permission")
			}
			if err := grant.undo(t.Context(), env); err != nil {
				t.Fatal(err)
			}
			for _, call := range runner.calls {
				if (call.name == testSetfaclCmd || call.name == "find") && slices.Contains(call.args, env.logsDir()) {
					t.Errorf("unexpected change to the log directory: %s %v", call.name, call.args)
				}
			}
			if !rollbackRunnerCalled(runner, testSetfaclCmd, "-R -m u:"+env.operatorUser+":"+evidenceReadPerms+" "+env.recorderDir()) {
				t.Error("missing recorder access command")
			}
		})
	}
}

func TestOperatorLogConsent(t *testing.T) {
	cmd := installCmd()
	flag := cmd.Flag("grant-operator-log-read")
	if flag == nil || flag.DefValue != "false" || !strings.Contains(flag.Usage, "all users") {
		t.Fatalf("expected a separate choice for access to all users' requests: %v", flag)
	}
	for _, tc := range []struct {
		name     string
		output   string
		location string
		want     string
	}{
		{"no file", "stdout", "", "logging.output"},
		{"outside logs", "file", "custom.log", "directly under"},
		{"inside recorder", "both", "recorder/custom.log", "logging.file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, dry := range []bool{true, false} {
				env, runner, _ := newFakeEnv(t)
				data := "forward_proxy:\n  enabled: true\nlogging:\n  output: " + tc.output + "\n"
				if tc.location != "" {
					data += "  file: " + filepath.Join(env.dataDir, tc.location) + "\n"
				}
				path := writePreflightConfig(t, "pipelock.yaml", data)
				err := runInstall(t.Context(), env, installOpts{configSource: path, dryRun: dry, grantOperatorLogRead: true})
				if err == nil || !strings.Contains(err.Error(), tc.want) || cliutil.ExitCodeOf(err) != cliutil.ExitConfig || len(runner.calls) != 0 {
					t.Fatalf("dry=%t: error %v, commands %v", dry, err, runner.calls)
				}
			}
		})
	}
}

func TestOperatorLogRepairUndoKeepsRecorderGrant(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	priorEvidenceTraversal(env, runner)
	old := evidenceACLInventory{Operator: env.operatorUser, Dirs: []string{env.recorderDir()}}
	if err := writeEvidenceACLInventory(env, old); err != nil {
		t.Fatal(err)
	}
	env.grantOperatorLogRead = true
	grant := stepGrantEvidenceACLs()
	if _, err := grant.apply(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	if !evidenceACLInventoryCovers(env, env.operatorUser, []string{env.logsDir(), env.recorderDir()}) {
		t.Error("grant missing from removal inventory")
	}
	runner.calls = nil
	if err := grant.undo(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	inv, err := loadEvidenceACLInventory(env)
	if err != nil || inv.Operator != old.Operator || !slices.Equal(inv.Dirs, old.Dirs) {
		t.Errorf("inventory after failed grant: %+v, %v", inv, err)
	}
	for _, call := range runner.calls {
		if call.name == testSetfaclCmd {
			t.Errorf("undo changed earlier access: %+v", call)
		}
	}
}

func TestOperatorLogAccessCheckAtPreviewAndInstall(t *testing.T) {
	env, _, out := newFakeEnv(t)
	env.serviceAuditLog = filepath.Join(env.logsDir(), "audit.log")
	stat := env.lstat
	env.lstat = func(path string) (os.FileInfo, error) {
		if path == env.serviceAuditLog {
			return nil, os.ErrPermission
		}
		return stat(path)
	}
	if err := checkOperatorLogPath(env, true); err != nil || !strings.Contains(out.String(), "[DEFERRED]") {
		t.Fatalf("preview of restricted file: %v, %s", err, out.String())
	}
	if err := checkOperatorLogPath(env, false); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("real installation failed to check log: %v", err)
	}
}

func TestOperatorLogPreflightRequiresACLReaderForRepairs(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		grant, retained, backup bool
	}{
		{"explicit grant", true, false, false},
		{"repair without log access", false, true, false},
		{"backup-only recovery", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _, _ := newFakeEnv(t)
			if err := os.Remove(filepath.Join(installContainCommandFixtures(t), "getfacl")); err != nil {
				t.Fatal(err)
			}
			if tc.retained {
				if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: env.operatorUser, Dirs: env.evidenceACLDirs()}); err != nil {
					t.Fatal(err)
				}
			}
			if tc.backup {
				if err := os.MkdirAll(filepath.Dir(env.evidenceACLInvPath), modeDirTraversable); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(env.evidenceACLInvPath+".bak", []byte(`{"cleanup":["60121"],"dirs":[]}`), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for _, check := range hostPreflightChecks(t.Context(), env, installOpts{grantOperatorLogRead: tc.grant}) {
				if err := check(); err != nil && strings.Contains(err.Error(), "getfacl missing") {
					return
				}
			}
			t.Fatal("preflight did not request the ACL reader")
		})
	}
}

func TestOperatorLogMissingOperator(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	env.operatorUser = ""
	env.grantOperatorLogRead = true
	step := stepGrantEvidenceACLs()
	if applied, err := step.apply(t.Context(), env); err == nil || applied || len(runner.calls) != 0 {
		t.Fatalf("unresolved reader: applied=%t, error=%v, commands=%v", applied, err, runner.calls)
	}
}

func TestOperatorLogACLInput(t *testing.T) {
	for _, tc := range []struct {
		uid, input string
	}{
		{"unknown", "user::r--,group::---,other::---"},
		{"501", ""},
		{"501", "partial"},
		{"501", "user::rw-,other::---"},
	} {
		if result, err := operatorLogACL(tc.input, tc.uid, false, true); err == nil || result != "" {
			t.Errorf("accepted ACL %q for %q as %q", tc.input, tc.uid, result)
		}
	}
}

func TestOperatorLogStagedPreflightChecksGrantPath(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	staged := stagedPipelockConfigPath(env)
	if err := os.MkdirAll(filepath.Dir(staged), modeDirTraversable); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged, []byte("forward_proxy:\n  enabled: true\nlogging:\n  output: stdout\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := preflightPipelockConfig(t.Context(), env, installOpts{configSource: "/tmp/source.yaml", grantOperatorLogRead: true}, false)
	if err == nil || !strings.Contains(err.Error(), "logging.output") {
		t.Fatalf("staged preflight accepted stdout-only config with log grant: %v", err)
	}
	audit := filepath.Join(env.logsDir(), "audit.log")
	if err := os.WriteFile(staged, []byte("forward_proxy:\n  enabled: true\nlogging:\n  output: file\n  file: "+audit+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := preflightPipelockConfig(t.Context(), env, installOpts{configSource: "/tmp/source.yaml", grantOperatorLogRead: true}, false); err != nil {
		t.Fatalf("staged preflight rejected valid managed log path: %v", err)
	}
}

func TestOperatorLogRejectsServiceAccountAtPreflight(t *testing.T) {
	for _, tc := range []struct {
		name     string
		operator string
		aliasOf  string
	}{
		{name: "agent name", operator: defaultAgentUser},
		{name: "proxy name", operator: defaultProxyUser},
		{name: "agent uid alias", operator: "agent-alias", aliasOf: defaultAgentUser},
		{name: "proxy uid alias", operator: "proxy-alias", aliasOf: defaultProxyUser},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, dry := range []bool{true, false} {
				env, runner, out := newFakeEnv(t)
				if tc.aliasOf != "" {
					target, err := env.lookupUser(tc.aliasOf)
					if err != nil {
						t.Fatal(err)
					}
					lookup := env.lookupUser
					env.lookupUser = func(name string) (*user.User, error) {
						if name == tc.operator {
							return &user.User{Username: name, Uid: target.Uid, Gid: target.Gid, HomeDir: "/home/" + name}, nil
						}
						return lookup(name)
					}
				}
				src := writePreflightConfig(t, "pipelock.yaml", "forward_proxy:\n  enabled: true\nlogging:\n  output: file\n  file: "+filepath.Join(env.logsDir(), "audit.log")+"\n")
				err := runInstall(t.Context(), env, installOpts{
					configSource:         src,
					operatorUser:         tc.operator,
					grantOperatorLogRead: true,
					dryRun:               dry,
				})
				if err == nil || !strings.Contains(err.Error(), "separate --operator-user") || cliutil.ExitCodeOf(err) != cliutil.ExitConfig || len(runner.calls) != 0 {
					t.Fatalf("dry=%t: err=%v exit=%d calls=%v", dry, err, cliutil.ExitCodeOf(err), runner.calls)
				}
				if strings.Contains(out.String(), "After startup, grant") {
					t.Fatalf("dry=%t: preview promised a grant to a refused account:\n%s", dry, out.String())
				}
			}
		})
	}
}
