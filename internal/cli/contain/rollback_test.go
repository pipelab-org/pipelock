// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestRunRollback_DryRunDoesNotShellOut(t *testing.T) {
	env, runner, buf := newFakeEnv(t)
	err := runRollback(context.Background(), env, rollbackOpts{dryRun: true, keepData: true})
	if err != nil {
		t.Fatalf("dry-run: %v", err)
	}
	if len(runner.calls) != 0 {
		t.Errorf("dry-run shelled out: %v", runner.calls)
	}
	if !strings.Contains(buf.String(), "planned actions") {
		t.Errorf("missing 'planned actions': %q", buf.String())
	}
	if !strings.Contains(buf.String(), env.pipelockTarget) || !strings.Contains(buf.String(), "--keep-data") {
		t.Errorf("plan should identify the executable removed with --keep-data: %q", buf.String())
	}
}

func TestRollbackViewerUserRequiresCreationRecord(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	env.displayUnitPath = filepath.Join(t.TempDir(), "display.service")
	env.lookupUser = func(name string) (*user.User, error) {
		if name == viewerUserName {
			return &user.User{Uid: "900", Gid: "900"}, nil
		}
		return &user.User{Uid: "1000", Gid: "1000"}, nil
	}
	remove := actionMaybeDeleteViewerUser(rollbackOpts{})
	if err := remove.undo(context.Background(), env); err != nil || runnerSaw(runner, "userdel -r "+viewerUserName) {
		t.Fatalf("pre-existing viewer deleted: %v", err)
	}
	marker := viewerCreationMarkerPath(env)
	if err := os.MkdirAll(filepath.Dir(marker), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, []byte("901\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := remove.undo(context.Background(), env); err == nil || !strings.Contains(err.Error(), "UID differs") || runnerSaw(runner, "userdel -r "+viewerUserName) {
		t.Fatalf("replacement viewer deleted: %v", err)
	}
	if err := os.WriteFile(marker, []byte("900\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := remove.undo(context.Background(), env); err != nil || !runnerSaw(runner, "userdel -r "+viewerUserName) {
		t.Fatalf("created viewer retained: %v", err)
	}
}

func TestRunRollback_ExecutesActionsInReverse(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	// Plant some artifacts so several actions have something to remove.
	if err := os.MkdirAll(filepath.Dir(env.sudoersPath), 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(env.sudoersPath, []byte("sudoers"), 0o440); err != nil { //nolint:gosec // sudoers requires 0o440 per visudo
		t.Fatalf("write: %v", err)
	}
	err := runRollback(context.Background(), env, rollbackOpts{keepData: true, keepUsers: true})
	if err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if _, err := os.Stat(env.sudoersPath); err == nil {
		t.Errorf("sudoers not removed")
	}
}

func TestActionRemoveAgentToolConfigs_RestoresPreExistingBackups(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	gitConfig := filepath.Join(env.agentHome, ".gitconfig")
	npmrc := filepath.Join(env.agentHome, ".npmrc")
	if err := os.MkdirAll(env.agentHome, 0o750); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	if err := os.WriteFile(gitConfig, []byte("managed"), 0o600); err != nil {
		t.Fatalf("write managed gitconfig: %v", err)
	}
	if err := os.WriteFile(gitConfig+".bak", []byte("pre-existing"), 0o600); err != nil {
		t.Fatalf("write backup gitconfig: %v", err)
	}
	if err := os.WriteFile(npmrc, []byte("managed"), 0o600); err != nil {
		t.Fatalf("write managed npmrc: %v", err)
	}

	if err := actionRemoveAgentToolConfigs().undo(context.Background(), env); err != nil {
		t.Fatalf("undo: %v", err)
	}
	got, err := os.ReadFile(filepath.Clean(gitConfig))
	if err != nil {
		t.Fatalf("read restored gitconfig: %v", err)
	}
	if string(got) != "pre-existing" {
		t.Fatalf("gitconfig = %q, want restored backup", got)
	}
	if _, err := os.Stat(npmrc); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("npmrc without backup should be removed, stat err=%v", err)
	}
}

func TestActionRemoveNetworkNamespaceRestoresOperatorState(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	record := loopbackForwarderRecord{
		Unit:      loopbackForwarderUnitBase("127.0.0.1", 9200),
		Host:      "127.0.0.1",
		Port:      9200,
		Owner:     "search-team",
		Reason:    "local retrieval",
		ExpiresAt: futureExpiryForTest,
	}
	data, err := json.MarshalIndent(loopbackForwarderInventory{Services: []loopbackForwarderRecord{record}}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(env.loopbackForwarderInvPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env.loopbackForwarderInvPath, append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	unitDir := filepath.Dir(env.proxyForwarderSocketPath)
	dynamicSocket := filepath.Join(unitDir, record.Unit+".socket")
	dynamicService := filepath.Join(unitDir, record.Unit+".service")
	for _, path := range []string{dynamicSocket, dynamicService} {
		if err := os.WriteFile(path, []byte("[Unit]\nDescription=Pipelock unit\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeManagedNamespaceUnits(t, env)
	operatorBody := "[Service]\nExecStart=/usr/local/bin/operator-owned-listener\n"
	for _, path := range []string{dynamicService, env.proxyForwarderServicePath} {
		if err := os.WriteFile(path+".bak", []byte(operatorBody), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(env.ownedLoopbackAnchorUnitPath+".bak", []byte(operatorBody), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := actionRemoveNetworkNamespace().undo(context.Background(), env); err != nil {
		t.Fatalf("remove network namespace: %v", err)
	}
	for _, path := range []string{dynamicService, env.proxyForwarderServicePath, env.ownedLoopbackAnchorUnitPath} {
		body, err := os.ReadFile(filepath.Clean(path))
		if err != nil || string(body) != operatorBody {
			t.Fatalf("operator unit %s = %q, %v", path, body, err)
		}
	}
	for _, path := range []string{dynamicSocket, env.proxyForwarderSocketPath, env.networkNamespaceUnitPath, env.ownedLoopbackAnchorUnitPath + ".bak", env.loopbackForwarderInvPath} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("managed path %s survived rollback: %v", path, err)
		}
	}
	for _, call := range []string{
		"systemctl disable --now " + record.Unit + ".socket",
		"systemctl disable --now " + filepath.Base(env.proxyForwarderSocketPath),
		"systemctl daemon-reload",
	} {
		if !fakeRunnerCalled(runner, call) {
			t.Fatalf("missing cleanup call %q: %v", call, runner.calls)
		}
	}
}

func TestActionRemoveNetworkNamespaceAggregatesCleanupFailures(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	record := loopbackForwarderRecord{Unit: loopbackForwarderUnitBase("127.0.0.1", 9200), Host: "127.0.0.1", Port: 9200}
	data, err := json.Marshal(loopbackForwarderInventory{Services: []loopbackForwarderRecord{record}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(env.loopbackForwarderInvPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env.loopbackForwarderInvPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	unitDir := filepath.Dir(env.proxyForwarderSocketPath)
	dynamicService := filepath.Join(unitDir, record.Unit+".service")
	for _, path := range []string{filepath.Join(unitDir, record.Unit+".socket"), dynamicService} {
		if err := os.WriteFile(path, []byte("[Unit]\nDescription=Pipelock unit\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeManagedNamespaceUnits(t, env)
	env.networkNamespaceUnitPath = ""
	runner.on(argvFor("systemctl", "disable", "--now", record.Unit+".socket"), "", 1, errors.New("dynamic disable failed"))
	runner.on(argvFor("systemctl", "disable", "--now", filepath.Base(env.proxyForwarderSocketPath)), "", 1, errors.New("proxy disable failed"))
	runner.on(argvFor("systemctl", "disable", "--now", filepath.Base(env.ownedLoopbackAnchorUnitPath)), "", 1, errors.New("legacy disable failed"))
	runner.on(argvFor("systemctl", "daemon-reload"), "", 1, errors.New("reload failed"))
	originalRemove := env.removeFile
	env.removeFile = func(path string) error {
		if path == env.proxyForwarderServicePath {
			return errors.New("remove failed")
		}
		return originalRemove(path)
	}

	err = actionRemoveNetworkNamespace().undo(context.Background(), env)
	if err == nil {
		t.Fatal("expected aggregated cleanup failure")
	}
	for _, want := range []string{"dynamic disable failed", "proxy disable failed", "legacy disable failed", "remove failed", "reload failed"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("cleanup error %q does not contain %q", err, want)
		}
	}
	for _, path := range []string{filepath.Join(unitDir, record.Unit+".socket"), env.loopbackForwarderInvPath, env.proxyForwarderSocketPath, env.ownedLoopbackAnchorUnitPath} {
		if _, statErr := os.Stat(path); statErr != nil {
			t.Fatalf("loopback record %s removed after failed close: %v", path, statErr)
		}
	}
}

func TestRollbackKeepsConfigDirWhenDoorwayCloseFails(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	record := loopbackForwarderRecord{Unit: loopbackForwarderUnitBase("127.0.0.1", 9200), Host: "127.0.0.1", Port: 9200}
	data, err := json.Marshal(loopbackForwarderInventory{Services: []loopbackForwarderRecord{record}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(env.loopbackForwarderInvPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env.loopbackForwarderInvPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	runner.on(argvFor("systemctl", "disable", "--now", record.Unit+".socket"), "", 1, errors.New("dynamic disable failed"))

	if err := actionRemoveNetworkNamespace().undo(context.Background(), env); err == nil || !strings.Contains(err.Error(), "dynamic disable failed") {
		t.Fatalf("namespace removal = %v, want the close failure", err)
	}
	err = actionMaybeRemoveDir(rollbackOpts{}, "config", func(e *installEnv) string { return e.configDir }).undo(context.Background(), env)
	if err == nil || !strings.Contains(err.Error(), "left "+env.configDir+" in place") {
		t.Fatalf("config removal = %v, want the directory retained", err)
	}
	if _, statErr := os.Stat(env.loopbackForwarderInvPath); statErr != nil {
		t.Fatalf("loopback inventory removed with the config directory: %v", statErr)
	}
}

func TestActionRemoveNetworkNamespaceRetryKeepsRestoredUnit(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	record := loopbackForwarderRecord{Unit: loopbackForwarderUnitBase("127.0.0.1", 9200), Host: "127.0.0.1", Port: 9200}
	data, err := json.Marshal(loopbackForwarderInventory{Services: []loopbackForwarderRecord{record}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(env.loopbackForwarderInvPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env.loopbackForwarderInvPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	unitDir := filepath.Dir(env.proxyForwarderSocketPath)
	socket := filepath.Join(unitDir, record.Unit+".socket")
	if err := os.WriteFile(socket, []byte("managed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(socket+".bak", []byte("operator\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	netns := filepath.Join(unitDir, record.Unit+"-netns.service")
	if err := os.WriteFile(netns, []byte("managed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	originalRemove := env.removeFile
	env.removeFile = func(path string) error {
		if path == netns {
			return errors.New("netns restore failed")
		}
		return originalRemove(path)
	}

	if err := actionRemoveNetworkNamespace().undo(context.Background(), env); err == nil || !strings.Contains(err.Error(), "netns restore failed") {
		t.Fatalf("first removal = %v, want the unit restore failure", err)
	}
	env.restoredBackups = nil
	env.archivedBackups = nil
	if err := actionRemoveNetworkNamespace().undo(context.Background(), env); err == nil || !strings.Contains(err.Error(), "netns restore failed") {
		t.Fatalf("retry = %v, want the same unfinished restore", err)
	}
	body, err := os.ReadFile(filepath.Clean(socket))
	if err != nil || string(body) != "operator\n" {
		t.Fatalf("restored socket after retry = %q, %v", body, err)
	}
}

func TestActionRemoveNetworkNamespaceKeepsInventoryWhenUnitRestoreFails(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	record := loopbackForwarderRecord{Unit: loopbackForwarderUnitBase("127.0.0.1", 9200), Host: "127.0.0.1", Port: 9200}
	data, err := json.Marshal(loopbackForwarderInventory{Services: []loopbackForwarderRecord{record}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(env.loopbackForwarderInvPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env.loopbackForwarderInvPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	netns := filepath.Join(filepath.Dir(env.proxyForwarderSocketPath), record.Unit+"-netns.service")
	if err := os.WriteFile(netns, []byte("managed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	originalRemove := env.removeFile
	env.removeFile = func(path string) error {
		if path == netns {
			return errors.New("netns restore failed")
		}
		return originalRemove(path)
	}

	err = actionRemoveNetworkNamespace().undo(context.Background(), env)
	if err == nil || !strings.Contains(err.Error(), "netns restore failed") {
		t.Fatalf("err = %v, want the unit restore failure", err)
	}
	if _, statErr := os.Stat(env.loopbackForwarderInvPath); statErr != nil {
		t.Fatalf("loopback inventory removed after failed unit restore: %v", statErr)
	}
	if _, statErr := os.Stat(netns); statErr != nil {
		t.Fatalf("netns unit removed after failed restore: %v", statErr)
	}
}

func assertRestorePathPositiveControl(t *testing.T) {
	t.Helper()
	env, _, _ := newFakeEnv(t)
	if err := os.MkdirAll(filepath.Dir(env.caExportPath), 0o750); err != nil {
		t.Fatalf("mkdir CA export directory: %v", err)
	}
	if err := os.WriteFile(env.caExportPath, []byte("managed"), 0o600); err != nil {
		t.Fatalf("write managed CA export: %v", err)
	}
	if err := os.WriteFile(env.caExportPath+".bak", []byte("previous"), 0o600); err != nil {
		t.Fatalf("write prior CA export: %v", err)
	}
	if err := actionRestorePath("CA export", func(e *installEnv) string { return e.caExportPath }).undo(context.Background(), env); err != nil {
		t.Fatalf("restore positive control: %v", err)
	}
	got, err := os.ReadFile(env.caExportPath)
	if err != nil || string(got) != "previous" {
		t.Fatalf("restored CA export = %q, %v; want prior export", got, err)
	}
}

func TestActionRestorePathRestoresOrRemovesCAExports(t *testing.T) {
	t.Run("positive control restores a previous export", func(t *testing.T) {
		assertRestorePathPositiveControl(t)
	})

	t.Run("without a backup removes only the managed export", func(t *testing.T) {
		assertRestorePathPositiveControl(t)
		env, _, _ := newFakeEnv(t)
		if err := os.MkdirAll(filepath.Dir(env.caExportPath), 0o750); err != nil {
			t.Fatalf("mkdir CA export directory: %v", err)
		}
		if err := os.WriteFile(env.caExportPath, []byte("managed"), 0o600); err != nil {
			t.Fatalf("write managed CA export: %v", err)
		}
		if err := actionRestorePath("CA export", func(e *installEnv) string { return e.caExportPath }).undo(context.Background(), env); err != nil {
			t.Fatalf("remove newly-created CA export: %v", err)
		}
		if _, err := os.Stat(env.caExportPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("newly-created CA export remains after rollback: %v", err)
		}
	})

	t.Run("rename failure is returned with the artifact label", func(t *testing.T) {
		assertRestorePathPositiveControl(t)
		env, _, _ := newFakeEnv(t)
		if err := os.MkdirAll(filepath.Dir(env.caExportPath), 0o750); err != nil {
			t.Fatalf("mkdir CA export directory: %v", err)
		}
		if err := os.WriteFile(env.caExportPath, []byte("managed"), 0o600); err != nil {
			t.Fatalf("write managed CA export: %v", err)
		}
		if err := os.WriteFile(env.caExportPath+".bak", []byte("previous"), 0o600); err != nil {
			t.Fatalf("write prior CA export: %v", err)
		}
		env.rename = func(string, string) error { return errors.New("rename denied") }

		err := actionRestorePath("CA export", func(e *installEnv) string { return e.caExportPath }).undo(context.Background(), env)
		if err == nil || !strings.Contains(err.Error(), "restore CA export") || !strings.Contains(err.Error(), "rename denied") {
			t.Fatalf("rename failure = %v", err)
		}
		if _, backupErr := os.Stat(env.caExportPath + ".bak"); backupErr != nil {
			t.Fatalf("rollback error discarded the recoverable backup: %v", backupErr)
		}
	})
}

func TestReadWrapperInventory_FallsBackToToolsList(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	writeTestToolsList(t, env, []toolsListEntry{
		{name: "claude", target: "/usr/local/bin/claude"},
		{name: "rustup", target: "/usr/local/bin/rustup"},
	})

	got := readWrapperInventory(env)
	want := []string{"plk-claude", "plk-rustup"}
	if !stringSlicesEqual(got, want) {
		t.Fatalf("wrappers = %#v, want %#v", got, want)
	}
}

func TestRollbackActions_KeepUsersSuppressesUserDel(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	// Make both users "exist" so the unguarded path would call userdel.
	env.lookupUser = func(name string) (*user.User, error) {
		return &user.User{Uid: "988", Gid: "988", Username: name}, nil
	}
	actions := rollbackActions(rollbackOpts{keepUsers: true, keepData: true})
	// Walk in reverse (matches runUndo) and call each undo. We don't go
	// through runUndo here because we want to assert that userdel was NOT
	// called by any of the user-delete actions.
	for i := len(actions) - 1; i >= 0; i-- {
		a := actions[i]
		if a.undo == nil {
			continue
		}
		_ = a.undo(context.Background(), env)
	}
	for _, c := range runner.calls {
		if c.name == testUserDel {
			t.Errorf("userdel called despite --keep-users: %v", c)
		}
	}
}

func TestRollbackActions_PurgeUsersOverridesKeepUsers(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	env.displayUnitPath = filepath.Join(t.TempDir(), "display.service")
	env.lookupUser = func(name string) (*user.User, error) {
		return &user.User{Uid: "988", Gid: "988", Username: name}, nil
	}
	if err := os.MkdirAll(filepath.Dir(viewerCreationMarkerPath(env)), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(viewerCreationMarkerPath(env), []byte("988\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	actions := rollbackActions(rollbackOpts{keepUsers: true, purgeUsers: true, keepData: true})
	for i := len(actions) - 1; i >= 0; i-- {
		a := actions[i]
		if a.undo == nil {
			continue
		}
		_ = a.undo(context.Background(), env)
	}
	// userdel must run for all three managed users.
	count := 0
	for _, c := range runner.calls {
		if c.name == testUserDel {
			count++
		}
	}
	if count != 3 {
		t.Errorf("expected 3 userdel calls (proxy + agent + viewer), got %d in %v", count, runner.calls)
	}
}

func TestRollbackActions_KeepDataLeavesDirs(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	// Plant the directories so we can check they survive.
	if err := os.MkdirAll(env.configDir, 0o750); err != nil {
		t.Fatalf("mkdir config: %v", err)
	}
	if err := os.MkdirAll(env.dataDir, 0o750); err != nil {
		t.Fatalf("mkdir data: %v", err)
	}
	// keep-data=true (default).
	actions := rollbackActions(rollbackOpts{keepData: true})
	for i := len(actions) - 1; i >= 0; i-- {
		a := actions[i]
		if a.undo == nil {
			continue
		}
		_ = a.undo(context.Background(), env)
	}
	if _, err := os.Stat(env.configDir); err != nil {
		t.Errorf("configDir removed despite --keep-data: %v", err)
	}
	if _, err := os.Stat(env.dataDir); err != nil {
		t.Errorf("dataDir removed despite --keep-data: %v", err)
	}
}

func TestRollbackActions_DropDataWhenKeepDataFalse(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	if err := os.MkdirAll(env.configDir, 0o750); err != nil {
		t.Fatalf("mkdir config: %v", err)
	}
	if err := os.MkdirAll(env.dataDir, 0o750); err != nil {
		t.Fatalf("mkdir data: %v", err)
	}
	actions := rollbackActions(rollbackOpts{keepData: false})
	for i := len(actions) - 1; i >= 0; i-- {
		a := actions[i]
		if a.undo == nil {
			continue
		}
		_ = a.undo(context.Background(), env)
	}
	if _, err := os.Stat(env.configDir); err == nil {
		t.Errorf("configDir survived --keep-data=false")
	}
	if _, err := os.Stat(env.dataDir); err == nil {
		t.Errorf("dataDir survived --keep-data=false")
	}
}

func TestRollbackDropDataDeletesTheViewerAccountItCreated(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	env.controlAuditDir = filepath.Join(t.TempDir(), "control-audit")
	env.viewerAccountMarkerPath = filepath.Join(env.configDir, "contain", "viewer-user.created")
	mustWriteFile(t, env.viewerAccountMarkerPath, "994\n")
	origLookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == viewerUserName {
			return &user.User{Uid: "994", Gid: "979", Username: name}, nil
		}
		return origLookup(name)
	}
	actions := rollbackActions(rollbackOpts{keepData: false})
	for i := len(actions) - 1; i >= 0; i-- {
		if name := actions[i].name; name == "delete-viewer-user" || strings.HasPrefix(name, "remove-dir-") {
			if err := actions[i].undo(context.Background(), env); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
	}
	deleted := slices.ContainsFunc(runner.calls, func(call fakeCall) bool {
		return call.name == "userdel" && slices.Contains(call.args, viewerUserName)
	})
	if !deleted {
		t.Fatalf("viewer account created by install was left behind: %v", runner.calls)
	}
}

// Install writes and enables these; for several releases nothing removed them.
func TestRollbackRemovesGuardForwarderAndDisplayState(t *testing.T) {
	for _, keepUsers := range []bool{false, true} {
		t.Run(fmt.Sprintf("keep-users=%v", keepUsers), func(t *testing.T) {
			env, runner, _ := newFakeEnv(t)
			env.readDir = os.ReadDir
			guard := []string{env.guardPathUnit, env.guardServiceUnit, env.guardScriptPath}
			for _, path := range append([]string{env.guardPathUnit + ".bak"}, guard...) {
				mustWriteFile(t, path, "[Unit]\nDescription=Pipelock unit\n")
			}
			writeManagedNamespaceUnits(t, env)
			state := filepath.Dir(displayAuthorityPath(env))
			if err := os.MkdirAll(state, 0o750); err != nil {
				t.Fatal(err)
			}
			actions := rollbackActions(rollbackOpts{keepUsers: keepUsers, keepData: true})
			for i := len(actions) - 1; i >= 0; i-- {
				switch actions[i].name {
				case "delete-agent-user", "remove-agent-network-namespace", "remove-display-state-dir":
					if err := actions[i].undo(t.Context(), env); err != nil {
						t.Fatalf("%s: %v", actions[i].name, err)
					}
				}
			}
			for _, path := range []string{env.namespaceForwarderServicePath, state} {
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s survived rollback: %v", path, err)
				}
			}
			if !runnerSaw(runner, "systemctl disable --now "+containedNamespaceForwarderUnit) {
				t.Error("the namespace forwarder was not disabled")
			}
			for _, path := range append(guard, env.guardPathUnit+".bak") {
				if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) == keepUsers {
					t.Errorf("%s: err = %v with keep-users=%v", path, err, keepUsers)
				}
			}
			if runnerSaw(runner, "systemctl disable --now "+filepath.Base(env.guardPathUnit)) == keepUsers {
				t.Errorf("guard disabled = %v with keep-users=%v", !keepUsers, keepUsers)
			}
		})
	}
}

func TestRollbackKeepsUnknownFilesInDisplayStateDir(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	env.readDir = os.ReadDir
	kept := filepath.Join(filepath.Dir(displayAuthorityPath(env)), "operator-notes")
	mustWriteFile(t, kept, "mine\n")
	if err := actionRemoveDisplayStateDir().undo(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(kept); err != nil {
		t.Fatal(err)
	}
	env.readDir = func(string) ([]os.DirEntry, error) { return nil, os.ErrPermission }
	if err := actionRemoveDisplayStateDir().undo(t.Context(), env); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("unreadable directory: %v", err)
	}
}

func TestRollbackReportsFirewallRulesItCouldNotDelete(t *testing.T) {
	for _, tc := range []struct {
		name, out string
		code      int
		err       error
		noRules   bool
		wantErr   bool
	}{
		{name: "deleted"},
		{name: "already gone", out: "Error: No such file or directory", code: 1},
		{name: "nft not installed and no rules file", err: exec.ErrNotFound, noRules: true},
		{name: "nft removed while rules may still be loaded", err: exec.ErrNotFound, wantErr: true},
		{name: "refused", out: "Error: Operation not permitted", code: 1, wantErr: true},
		{name: "could not run", err: errors.New("fork failed"), wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, runner, _ := newFakeEnv(t)
			if !tc.noRules {
				mustWriteFile(t, env.nftRulesPath, "rules\n")
			}
			runner.on(nftExecutable(env)+" delete table inet "+env.nftTableOrDefault(), tc.out, tc.code, tc.err)
			err := actionRemoveNFTRules().undo(t.Context(), env)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error = %v", err, tc.wantErr)
			}
			// Kept rules let the next rollback try again.
			if _, statErr := os.Stat(env.nftRulesPath); (statErr == nil) != tc.wantErr {
				t.Fatalf("rules file: %v", statErr)
			}
		})
	}
}

func TestRollbackReportsGuardCleanupFailures(t *testing.T) {
	for _, tc := range []struct {
		name, command, want string
		blockRemoval        bool
		wantFiles           bool
	}{
		{name: "path unit won't disable", command: "disable --now %path", want: "disable credential guard", wantFiles: true},
		{name: "service won't stop", command: "stop %service", want: "stop credential guard", wantFiles: true},
		{name: "a file won't go", blockRemoval: true, want: "remove "},
		{name: "systemd won't reload", command: "daemon-reload", want: "systemctl exited 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, runner, _ := newFakeEnv(t)
			files := []string{env.guardPathUnit, env.guardServiceUnit, env.guardScriptPath}
			for _, path := range files {
				mustWriteFile(t, path, "installed\n")
			}
			if tc.command != "" {
				command := strings.NewReplacer("%path", filepath.Base(env.guardPathUnit), "%service", filepath.Base(env.guardServiceUnit)).Replace(tc.command)
				runner.on("systemctl "+command, "Failed to connect to bus\n", 1, nil)
			}
			if tc.blockRemoval {
				remove := env.removeFile
				env.removeFile = func(path string) error {
					if path == env.guardScriptPath {
						return os.ErrPermission
					}
					return remove(path)
				}
			}
			if err := removeCredentialGuard(t.Context(), env); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			for _, path := range files {
				_, err := os.Stat(path)
				if tc.wantFiles && err != nil {
					t.Errorf("guard can't be retried with %s gone: %v", path, err)
				}
			}
		})
	}
}

func TestRollbackKeepsGuardAfterAgentDeletionFails(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	mustWriteFile(t, env.guardPathUnit, "installed\n")
	runner.on("userdel -r "+env.agentUserName, "account is still in use\n", 8, nil)
	opts := rollbackOpts{keepData: true}
	var cleanup []step
	for _, action := range rollbackActions(opts) {
		switch action.name {
		case "delete-agent-user", "remove-credential-guard":
			cleanup = append(cleanup, action)
		}
	}
	if err := runUndo(t.Context(), env, env.out, cleanup); err == nil || !strings.Contains(err.Error(), "account is still in use") {
		t.Fatalf("rollback error = %v", err)
	}
	if runnerSaw(runner, "systemctl disable --now "+filepath.Base(env.guardPathUnit)) {
		t.Error("rollback disabled the credential guard while the agent account remained")
	}
	if _, err := os.Stat(env.guardPathUnit); err != nil {
		t.Errorf("rollback removed the guard unit: %v", err)
	}
}

func TestRollbackActions_RemovesWrappersFromInventory(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	// Plant wrapper inventory with a custom tool plus standard ones.
	if err := os.MkdirAll(filepath.Dir(env.wrapperInvPath), 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	inv := wrapperInventory{Wrappers: append(append([]string{}, defaultToolWrappers...), "plk-custom")}
	data, _ := json.MarshalIndent(inv, "", "  ")
	if err := os.WriteFile(env.wrapperInvPath, append(data, '\n'), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	// Plant the wrapper files so we can confirm removal.
	for _, w := range inv.Wrappers {
		if err := os.WriteFile(filepath.Join(env.wrapperDir, w), []byte("#!/bin/bash\n"), 0o755); err != nil { //nolint:gosec // tmpdir
			t.Fatalf("plant wrapper %s: %v", w, err)
		}
	}

	actions := rollbackActions(rollbackOpts{keepData: true})
	// Find the remove-tool-wrappers action and invoke it.
	for _, a := range actions {
		if a.name == "remove-tool-wrappers" {
			if err := a.undo(context.Background(), env); err != nil {
				t.Fatalf("undo: %v", err)
			}
			break
		}
	}
	for _, w := range inv.Wrappers {
		if _, err := os.Stat(filepath.Join(env.wrapperDir, w)); err == nil {
			t.Errorf("wrapper %s not removed", w)
		}
	}
}

func TestRollbackActions_RevokesWorkspaceACLsBeforeUserDelete(t *testing.T) {
	cases := []struct {
		name           string
		opts           rollbackOpts
		wantInventory  bool
		assertOrdering bool
	}{
		{
			name:           "keep-data preserves inventory",
			opts:           rollbackOpts{keepData: true},
			wantInventory:  true,
			assertOrdering: true,
		},
		{
			name:           "purge removes inventory",
			opts:           rollbackOpts{keepData: false},
			wantInventory:  false,
			assertOrdering: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, runner, _ := newFakeEnv(t)
			workspace := t.TempDir()
			if err := writeWorkspaceInventory(env, workspaceInventory{Workspaces: []workspaceGrant{
				{Path: workspace, Mode: workspaceModeReadOnly},
			}}); err != nil {
				t.Fatalf("write workspace inventory: %v", err)
			}
			env.lookupUser = func(name string) (*user.User, error) {
				return &user.User{Uid: "988", Gid: "988", Username: name}, nil
			}

			actions := rollbackActions(tc.opts)
			for i := len(actions) - 1; i >= 0; i-- {
				a := actions[i]
				if a.undo == nil {
					continue
				}
				_ = a.undo(context.Background(), env)
			}

			if tc.assertOrdering {
				revokeIndex, userdelIndex := -1, -1
				for i, call := range runner.calls {
					if call.name == testSetfaclCmd && revokeIndex == -1 {
						revokeIndex = i
					}
					if call.name == testUserDel && userdelIndex == -1 {
						userdelIndex = i
					}
				}
				if revokeIndex == -1 || userdelIndex == -1 || revokeIndex > userdelIndex {
					t.Fatalf("workspace ACL revoke must happen before userdel; calls=%+v", runner.calls)
				}
			}

			_, statErr := os.Stat(env.workspaceInvPath)
			if tc.wantInventory && statErr != nil {
				t.Fatalf("inventory must be preserved with keep-data=true: %v", statErr)
			}
			if !tc.wantInventory && statErr == nil {
				t.Fatalf("inventory must be removed with keep-data=false")
			}
		})
	}
}

func TestRollbackActions_RevokesAncestorsForDeletedWorkspace(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	parent := t.TempDir()
	workspace := filepath.Join(parent, "deleted")
	if err := writeWorkspaceInventory(env, workspaceInventory{Workspaces: []workspaceGrant{
		{Path: workspace, Mode: workspaceModeReadOnly},
	}}); err != nil {
		t.Fatalf("write workspace inventory: %v", err)
	}
	env.lookupUser = func(name string) (*user.User, error) {
		return &user.User{Uid: "988", Gid: "988", Username: name}, nil
	}

	actions := rollbackActions(rollbackOpts{keepData: true})
	for i := len(actions) - 1; i >= 0; i-- {
		a := actions[i]
		if a.undo == nil {
			continue
		}
		_ = a.undo(context.Background(), env)
	}

	var ancestorCleanup bool
	for _, call := range runner.calls {
		if call.name == testSetfaclCmd && containsArg(call.args, parent) {
			ancestorCleanup = true
		}
	}
	if !ancestorCleanup {
		t.Fatalf("rollback did not clean parent ACL for deleted workspace; calls=%+v", runner.calls)
	}
}

func TestRollbackActions_FailsOnMalformedWorkspaceInventory(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	if err := os.MkdirAll(filepath.Dir(env.workspaceInvPath), 0o750); err != nil {
		t.Fatalf("mkdir inventory dir: %v", err)
	}
	if err := os.WriteFile(env.workspaceInvPath, []byte("{nope"), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	actions := rollbackActions(rollbackOpts{keepData: true})
	for _, a := range actions {
		if a.name == "revoke-workspace-acls" {
			err := a.undo(context.Background(), env)
			if err == nil || !strings.Contains(err.Error(), "workspaces.json") {
				t.Fatalf("err = %v, want malformed inventory failure", err)
			}
			return
		}
	}
	t.Fatal("revoke-workspace-acls action not found")
}

func TestRollback_DryRunPrintsPlan(t *testing.T) {
	actions := rollbackActions(rollbackOpts{keepData: true})
	var buf bytes.Buffer
	printPlan(&buf, "rollback plan:", actions)
	out := buf.String()
	// Spot-check a few entries from the install order.
	for _, want := range []string{
		"delete proxy user",
		"delete agent user",
		"remove pipelock binary",
		"remove /etc/sudoers.d/50-pipelock-agent",
		"drop pipelock_containment table",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("plan missing %q in:\n%s", want, out)
		}
	}
}

func TestRollback_RunUndoContinuesOnPerActionError(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	// Force an undo to fail.
	first := step{
		name: "fails", desc: "fails",
		undo: func(context.Context, *installEnv) error { return errAny() },
	}
	second := step{
		name: "ok", desc: "ok",
		undo: func(context.Context, *installEnv) error { return nil },
	}
	var buf bytes.Buffer
	if err := runUndo(context.Background(), env, &buf, []step{first, second}); err == nil {
		t.Fatalf("expected joined error")
	}
	out := buf.String()
	if !strings.Contains(out, "[FAIL] fails") {
		t.Errorf("missing fail line: %q", out)
	}
	if !strings.Contains(out, "[ OK ] ok") {
		t.Errorf("missing ok line: %q", out)
	}
}

func errAny() error { return jsonError("synthetic") }

// jsonError makes a small typed error for the test above without inflating
// the package's import surface.
type jsonError string

func (j jsonError) Error() string { return string(j) }

func TestReadWrapperInventory_FallsBackToDefaults(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	got := readWrapperInventory(env) // file does not exist yet
	if len(got) != len(defaultToolWrappers) {
		t.Errorf("fallback len: got %d, want %d", len(got), len(defaultToolWrappers))
	}
}

func TestRollbackCmd_Wiring(t *testing.T) {
	cmd := rollbackCmd()
	if !strings.Contains(cmd.Long, defaultPipelockTarget) {
		t.Errorf("help should identify the executable that rollback removes: %q", cmd.Long)
	}
	if cmd.Use != "rollback" {
		t.Errorf("Use: %q", cmd.Use)
	}
	for _, f := range []string{"dry-run", "keep-data", "keep-users", "purge-users"} {
		if cmd.Flag(f) == nil {
			t.Errorf("missing flag %s", f)
		}
	}
}

// Each rollback is a new process, so only what is on disk can say whose unit
// it is.
func TestRepeatedRollbackKeepsOperatorUnitsAndRemovesOurs(t *testing.T) {
	const operators = "[Unit]\nDescription=site doorway for Pipelock\n"
	for _, tc := range []struct {
		name            string
		wantKept, older bool
	}{
		{name: "operator's file from before install", wantKept: true},
		{name: "older Pipelock unit from an upgrade", older: true},
		{name: "no backup"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, runner, _ := newFakeEnv(t)
			units := writeManagedNamespaceUnits(t, env)
			for path, body := range units {
				if tc.wantKept {
					mustWriteFile(t, path+".bak", operators)
				} else if tc.older {
					mustWriteFile(t, path+".bak", body+"\n# previous install\n")
				}
			}
			for range 3 {
				env.restoredBackups, env.archivedBackups = nil, nil
				runner.calls = nil
				if err := actionRemoveNetworkNamespace().undo(t.Context(), env); err != nil {
					t.Fatal(err)
				}
			}
			for path := range units {
				data, err := os.ReadFile(filepath.Clean(path))
				if tc.wantKept && string(data) != operators {
					t.Errorf("%s = %q, %v; the operator's unit is gone", filepath.Base(path), data, err)
				}
				if !tc.wantKept && !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s survived: %q", filepath.Base(path), data)
				}
				// The last rollback must not stop a unit it leaves in place.
				if tc.wantKept && runnerSaw(runner, "systemctl disable --now "+filepath.Base(path)) {
					t.Errorf("%s was stopped again", filepath.Base(path))
				}
			}
		})
	}
}

func TestRollbackReportsAUnitItCannotIdentify(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	mustWriteFile(t, env.networkNamespaceUnitPath, "[Unit]\n")
	read := env.readFile
	env.readFile = func(path string) ([]byte, error) {
		if path == env.networkNamespaceUnitPath {
			return nil, os.ErrPermission
		}
		return read(path)
	}
	if err := actionRemoveNetworkNamespace().undo(t.Context(), env); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(env.networkNamespaceUnitPath); err != nil {
		t.Fatalf("an unidentified unit was removed: %v", err)
	}
}

func TestRollbackKeepsOperatorUnitVariants(t *testing.T) {
	for _, name := range []string{"description mentions Pipelock", "linked unit", "dangling link", "masked unit", "empty unit"} {
		t.Run(name, func(t *testing.T) {
			env, runner, _ := newFakeEnv(t)
			path := env.networkNamespaceUnitPath
			var link string
			switch name {
			case "description mentions Pipelock":
				mustWriteFile(t, path, "[Unit]\nDescription=Site monitoring for Pipelock\n")
			case "linked unit":
				link = filepath.Join(t.TempDir(), "operator.service")
				mustWriteFile(t, link, renderContainedNetworkNamespaceUnit())
			case "dangling link":
				link = filepath.Join(t.TempDir(), "future.service")
			case "masked unit":
				link = "/dev/null"
			case "empty unit":
				mustWriteFile(t, path, "")
			}
			if link != "" {
				if err := os.Symlink(link, path); err != nil {
					t.Fatal(err)
				}
			}
			if err := actionRemoveNetworkNamespace().undo(t.Context(), env); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(path); err != nil {
				t.Errorf("operator path was removed: %v", err)
			}
			if runnerSaw(runner, "systemctl disable --now "+filepath.Base(env.networkNamespaceUnitPath)) {
				t.Error("rollback attempted to stop the operator's unit")
			}
		})
	}
}

func writeManagedNamespaceUnits(t *testing.T, env *installEnv) map[string]string {
	t.Helper()
	units := map[string]string{
		env.namespaceForwarderServicePath: renderContainedNamespaceForwarderUnit(env.pipelockTarget, env.agentUserName, env.proxyPort),
		env.proxyForwarderSocketPath:      renderContainedProxySocketUnit(env.agentUserName),
		env.proxyForwarderServicePath:     renderContainedProxyForwarderUnit(env.pipelockTarget, env.proxyUserName, env.proxyPort),
		env.networkNamespaceUnitPath:      renderContainedNetworkNamespaceUnit(),
		// Legacy anchor produced before private namespace containment.
		env.ownedLoopbackAnchorUnitPath: "[Unit]\nDescription=Pipelock contained loopback cgroup anchor\nBefore=pipelock-containment-nft.service\n\n[Service]\nType=simple\nSlice=pipelock_contained.slice\nExecStart=/usr/bin/sleep infinity\nRestart=always\nRestartSec=1\n\n[Install]\nWantedBy=multi-user.target\n",
	}
	for path, body := range units {
		mustWriteFile(t, path, body)
	}
	return units
}

// v3.6.0 put the doorway socket at another path. Its unit is still ours.
func TestRollbackRemovesTheFirstReleasesDoorwaySocket(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	path := env.proxyForwarderSocketPath
	mustWriteFile(t, path, strings.Replace(renderContainedProxySocketUnit(env.agentUserName), containedDoorwaySocketPath, "/run/pipelock-agent-proxy.sock", 1))
	if err := actionRemoveNetworkNamespace().undo(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) || !runnerSaw(runner, "systemctl disable --now "+filepath.Base(path)) {
		t.Fatalf("the old doorway socket was taken for the operator's: %v", err)
	}
}

func TestRollbackKeepsOperatorDoorwaySocketWithSimilarPath(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	path := env.proxyForwarderSocketPath
	body := strings.Replace(renderContainedProxySocketUnit(env.agentUserName), containedDoorwaySocketPath, "/run/pipelock-agent-proxy-local.sock", 1)
	mustWriteFile(t, path, body)
	if err := actionRemoveNetworkNamespace().undo(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Clean(path))
	if err != nil || string(got) != body || runnerSaw(runner, "systemctl disable --now "+filepath.Base(path)) {
		t.Fatalf("rollback touched the operator's socket: %q, %v", got, err)
	}
}

func TestRollbackKeepsOperatorNamespaceUnitLoadedFromAnotherPath(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	unit := filepath.Base(env.networkNamespaceUnitPath)
	fragment := filepath.Join(t.TempDir(), unit)
	mustWriteFile(t, fragment, "[Service]\nExecStart=/usr/bin/true\n")
	runner.on(argvFor("systemctl", "show", "--property=FragmentPath", "--value", unit), fragment+"\n", 0, nil)
	if err := actionRemoveNetworkNamespace().undo(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"disable --now ", "disable --runtime --now "} {
		if runnerSaw(runner, "systemctl "+flag+unit) {
			t.Errorf("rollback disabled the operator's loaded unit: %s", flag)
		}
	}
}

func TestRollbackUnitInspectionErrorsPreserveUnitAndContinue(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(t *testing.T, env *installEnv, runner *fakeRunner, unitPath, unit string)
		wantErr string
	}{
		{
			name: "fragment path systemctl exec error",
			setup: func(_ *testing.T, _ *installEnv, runner *fakeRunner, _, unit string) {
				runner.on(argvFor("systemctl", "show", "--property=FragmentPath", "--value", unit), "", -1, errors.New("dbus unavailable"))
			},
			wantErr: "inspect loaded unit",
		},
		{
			name: "fragment path systemctl nonzero exit",
			setup: func(_ *testing.T, _ *installEnv, runner *fakeRunner, _, unit string) {
				runner.on(argvFor("systemctl", "show", "--property=FragmentPath", "--value", unit), "Failed to get properties\n", 1, nil)
			},
			wantErr: "inspect loaded unit",
		},
		{
			name: "invalid relative fragment path",
			setup: func(_ *testing.T, _ *installEnv, runner *fakeRunner, _, unit string) {
				runner.on(argvFor("systemctl", "show", "--property=FragmentPath", "--value", unit), "relative/unit.service\n", 0, nil)
			},
			wantErr: "unexpected fragment path",
		},
		{
			name: "backup lstat error",
			setup: func(t *testing.T, env *installEnv, _ *fakeRunner, unitPath, _ string) {
				mustWriteFile(t, unitPath, renderContainedNetworkNamespaceUnit())
				mustWriteFile(t, unitPath+".bak", "[Service]\nExecStart=/usr/bin/true\n")
				baseLstat := env.lstat
				env.lstat = func(path string) (os.FileInfo, error) {
					if path == unitPath+".bak" {
						return nil, os.ErrPermission
					}
					return baseLstat(path)
				}
			},
			wantErr: "inspect backup",
		},
		{
			name: "non-regular backup",
			setup: func(t *testing.T, env *installEnv, _ *fakeRunner, unitPath, _ string) {
				mustWriteFile(t, unitPath, renderContainedNetworkNamespaceUnit())
				if err := os.MkdirAll(unitPath+".bak", 0o750); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "not a regular file",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env, runner, _ := newFakeEnv(t)
			unitPath := env.networkNamespaceUnitPath
			unit := filepath.Base(unitPath)
			otherPath := env.proxyForwarderSocketPath
			otherUnit := filepath.Base(otherPath)
			mustWriteFile(t, otherPath, renderContainedProxySocketUnit(env.agentUserName))

			tc.setup(t, env, runner, unitPath, unit)

			err := actionRemoveNetworkNamespace().undo(t.Context(), env)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("undo() err = %v, want substring %q", err, tc.wantErr)
			}
			for _, flag := range []string{"disable --now ", "disable --runtime --now "} {
				if runnerSaw(runner, "systemctl "+flag+unit) {
					t.Errorf("rollback disabled inspected unit on error: %s", flag)
				}
			}
			// Backup and unit file (when created by the case) must stay intact.
			if tc.name == "backup lstat error" || tc.name == "non-regular backup" {
				if _, statErr := os.Lstat(unitPath); statErr != nil {
					t.Errorf("unit file removed despite inspection error: %v", statErr)
				}
				if _, statErr := os.Lstat(unitPath + ".bak"); statErr != nil {
					t.Errorf("backup removed despite inspection error: %v", statErr)
				}
			}
			// Cleanup must continue for the other managed unit.
			if !runnerSaw(runner, "systemctl disable --now "+otherUnit) {
				t.Errorf("rollback did not continue to disable %s: %v", otherUnit, runner.calls)
			}
			if _, statErr := os.Lstat(otherPath); !errors.Is(statErr, os.ErrNotExist) {
				t.Errorf("rollback left other managed unit %s behind: %v", otherPath, statErr)
			}
		})
	}
}
