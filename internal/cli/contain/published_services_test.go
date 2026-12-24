// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"context"
	"errors"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/testport"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// futureExpiryForTest is an expiry that has not passed whenever the test runs,
// derived from the clock so no pinned calendar date can turn a passing test red.
var futureExpiryForTest = time.Now().UTC().AddDate(1, 0, 0).Format(time.RFC3339)

// expiredPublishedTestConfig is publishedTestConfig with an expiry that has
// already passed. It fails the test if the substitution does not apply, so a
// fixture change can never leave an "expired" case silently unexpired.
func expiredPublishedTestConfig(t *testing.T) string {
	t.Helper()
	past := time.Now().UTC().AddDate(0, 0, -1).Format(time.RFC3339)
	expired := strings.Replace(publishedTestConfig, futureExpiryForTest, past, 1)
	if expired == publishedTestConfig {
		t.Fatal("expired fixture did not change the expiry")
	}
	return expired
}

var publishedTestConfig = "containment:\n  published_services:\n" +
	"    - name: viewer\n      agent_port: 5900\n      operator_user: operator\n" +
	"      owner: ops\n      reason: watch the agent display\n      expires_at: \"" + futureExpiryForTest + "\"\n"

func publishedTestService() config.ContainmentPublishedService {
	return config.ContainmentPublishedService{
		Name: "viewer", AgentPort: 5900, OperatorUser: "operator",
		Owner: "ops", Reason: "watch the agent display", ExpiresAt: futureExpiryForTest,
	}
}

func TestRenderPublishedUnits(t *testing.T) {
	svc := publishedTestService()
	socket := renderPublishedSocketUnit(svc)
	for _, want := range []string{
		"ListenStream=/run/pipelock-contain-published/viewer.sock\n",
		"SocketUser=operator\n", "SocketGroup=root\n", "SocketMode=0600\n", "DirectoryMode=0755\n",
	} {
		if !strings.Contains(socket, want) {
			t.Fatalf("socket unit missing %q:\n%s", want, socket)
		}
	}
	relay := renderPublishedForwarderUnit("/usr/local/bin/pipelock", "pipelock-proxy", svc)
	for _, want := range []string{
		"JoinsNamespaceOf=" + containedNetworkNamespaceUnit + "\n",
		"PrivateNetwork=true\n",
		"User=pipelock-proxy\n",
		"ExecStart=/usr/local/bin/pipelock contain netns-forward --systemd-listener --target-tcp 127.0.0.1:5900\n",
	} {
		if !strings.Contains(relay, want) {
			t.Fatalf("relay unit missing %q:\n%s", want, relay)
		}
	}
	if strings.Contains(relay, "User=pipelock-agent") || strings.Contains(relay, "Group=pipelock-agent") {
		t.Fatalf("relay must never run as the agent account:\n%s", relay)
	}
	if files := publishedServiceFiles("/u", "/p", "proxy", svc); len(files) != 2 {
		t.Fatalf("unix-only publication renders %d files, want 2", len(files))
	}
	svc.AgentHost = "::1"
	svc.HostListen = "127.0.0.1:15900"
	files := publishedServiceFiles("/u", "/p", "proxy", svc)
	if len(files) != 4 || filepath.Base(files[2].path) != "pipelock-published-viewer-tcp.socket" {
		t.Fatalf("tcp opt-in files = %+v", files)
	}
	if !strings.Contains(files[2].body, "ListenStream=127.0.0.1:15900\n") || !strings.Contains(files[3].body, "--target-tcp [::1]:5900\n") {
		t.Fatalf("tcp opt-in bodies wrong:\n%s\n%s", files[2].body, files[3].body)
	}
}

func publishedInstallEnv(t *testing.T, configBody string) (*installEnv, *fakeRunner) {
	t.Helper()
	env, runner, _ := newFakeEnv(t)
	if err := os.MkdirAll(env.configDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(env.proxyForwarderSocketPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(managedPipelockConfigPath(env), []byte(configBody), 0o600); err != nil {
		t.Fatal(err)
	}
	return env, runner
}

func runnerSaw(runner *fakeRunner, argv string) bool {
	for _, call := range runner.calls {
		if call.name+" "+strings.Join(call.args, " ") == argv {
			return true
		}
	}
	return false
}

func TestInstallPublishedServicesLifecycle(t *testing.T) {
	env, runner := publishedInstallEnv(t, publishedTestConfig)
	unitDir := filepath.Dir(env.proxyForwarderSocketPath)
	socketPath := filepath.Join(unitDir, "pipelock-published-viewer.socket")
	recordPath := publishedServiceRecordPath(env.loopbackForwarderInvPath)

	// Fresh install.
	if _, err := runSteps(context.Background(), env, env.out, []step{stepInstallPublishedServices(nil)}); err != nil {
		t.Fatalf("install: %v", err)
	}
	if body, err := os.ReadFile(filepath.Clean(socketPath)); err != nil || !strings.Contains(string(body), "SocketUser=operator") {
		t.Fatalf("socket unit not written: %v %q", err, body)
	}
	if !runnerSaw(runner, "systemctl enable --now pipelock-published-viewer.socket") {
		t.Fatalf("endpoint not started: %v", runner.calls)
	}
	records, err := readPublishedServiceRecords(env)
	if err != nil || len(records.Services) != 1 || records.Services[0].HostSocket != "/run/pipelock-contain-published/viewer.sock" {
		t.Fatalf("records = %+v, %v", records, err)
	}

	// Rerun with the endpoint live: nothing changes.
	runner.on(argvFor("systemctl", "is-enabled", "pipelock-published-viewer.socket"), "enabled\n", 0, nil)
	runner.on(argvFor("systemctl", "is-active", "pipelock-published-viewer.socket"), "active\n", 0, nil)
	changed, err := stepInstallPublishedServices(nil).apply(context.Background(), env)
	if err != nil || changed {
		t.Fatalf("idempotent rerun changed=%v err=%v", changed, err)
	}

	// Expiry after a prior successful install: reload hands the step an
	// empty set, and the doorway must close and its files go away.
	runner.calls = nil
	empty := []config.ContainmentPublishedService{}
	if _, err := runSteps(context.Background(), env, env.out, []step{stepInstallPublishedServices(&empty)}); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if !runnerSaw(runner, "systemctl disable --now pipelock-published-viewer.socket") {
		t.Fatalf("expired endpoint not closed: %v", runner.calls)
	}
	if _, err := os.Stat(socketPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("revoked socket unit still present: %v", err)
	}
	records, err = readPublishedServiceRecords(env)
	if err != nil || len(records.Services) != 0 {
		t.Fatalf("records after revoke = %+v, %v", records, err)
	}
	if _, err := os.Stat(recordPath); err != nil {
		t.Fatalf("record file must remain as the empty set: %v", err)
	}
}

func TestPublishedReconcileKeepsRevokedUnitRecordedUntilDisabled(t *testing.T) {
	env, runner := publishedInstallEnv(t, publishedTestConfig)
	if _, err := stepInstallPublishedServices(nil).apply(context.Background(), env); err != nil {
		t.Fatalf("positive control install: %v", err)
	}
	unit := "pipelock-published-viewer.socket"
	disable := argvFor("systemctl", "disable", "--now", unit)
	runner.on(disable, "", 1, errors.New("injected disable failure"))
	empty := []config.ContainmentPublishedService{}
	if _, err := stepInstallPublishedServices(&empty).apply(context.Background(), env); err == nil || !strings.Contains(err.Error(), "injected disable failure") {
		t.Fatalf("disable failure = %v", err)
	}
	if !runnerSaw(runner, "systemctl disable --now "+unit) {
		t.Fatal("disable mutation was not reached")
	}
	records, err := readPublishedServiceRecords(env)
	if err != nil || len(records.Services) != 1 || records.Services[0].Unit != "pipelock-published-viewer" {
		t.Fatalf("failed disable lost revoked unit: %+v, %v", records, err)
	}
	runner.on(disable, "", 0, nil)
	runner.calls = nil
	if _, err := stepInstallPublishedServices(&empty).apply(context.Background(), env); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if !runnerSaw(runner, "systemctl disable --now "+unit) {
		t.Fatal("retry did not disable recorded revoked unit")
	}
}

func TestRemovePublishedServicesRetryKeepsRestoredUnit(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	if err := os.MkdirAll(filepath.Dir(env.loopbackForwarderInvPath), 0o750); err != nil {
		t.Fatal(err)
	}
	recordPath := publishedServiceRecordPath(env.loopbackForwarderInvPath)
	body := "{\"services\":[{\"unit\":\"pipelock-published-viewer\",\"name\":\"viewer\",\"agent_port\":5900,\"operator_user\":\"operator\",\"owner\":\"ops\",\"reason\":\"watch the agent display\",\"expires_at\":\"2099-01-01T00:00:00Z\"}]}\n"
	if err := os.WriteFile(recordPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	unitDir := filepath.Dir(env.proxyForwarderSocketPath)
	socket := filepath.Join(unitDir, "pipelock-published-viewer.socket")
	service := filepath.Join(unitDir, "pipelock-published-viewer.service")
	if err := os.MkdirAll(unitDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(socket, []byte("managed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(socket+".bak", []byte("operator\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(service, []byte("managed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	originalRemove := env.removeFile
	env.removeFile = func(path string) error {
		if path == service {
			return errors.New("service restore failed")
		}
		return originalRemove(path)
	}

	if err := removePublishedServices(context.Background(), env); err == nil || !strings.Contains(err.Error(), "service restore failed") {
		t.Fatalf("first removal = %v, want the unit restore failure", err)
	}
	env.restoredBackups = nil
	env.archivedBackups = nil
	if err := removePublishedServices(context.Background(), env); err == nil || !strings.Contains(err.Error(), "service restore failed") {
		t.Fatalf("retry = %v, want the same unfinished restore", err)
	}
	got, err := os.ReadFile(filepath.Clean(socket))
	if err != nil || string(got) != "operator\n" {
		t.Fatalf("restored socket after retry = %q, %v", got, err)
	}
}

func TestRestoreJournalWriteFailureKeepsBackup(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	dir := t.TempDir()
	inventory := filepath.Join(dir, "published-services.json")
	socket := filepath.Join(dir, "unit.socket")
	if err := os.WriteFile(socket, []byte("managed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(socket+".bak", []byte("operator\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	journal := doorwayRestoreJournalPath(inventory)
	originalWrite := env.writeFile
	env.writeFile = func(path string, contents []byte, mode os.FileMode) error {
		if path == journal {
			return errors.New("journal write failed")
		}
		return originalWrite(path, contents, mode)
	}

	if err := restoreJournaledBackup(env, inventory, socket); err == nil || !strings.Contains(err.Error(), "journal write failed") {
		t.Fatalf("restore = %v, want the journal write failure", err)
	}
	env.restoredBackups = nil
	env.archivedBackups = nil
	env.writeFile = originalWrite
	if err := restoreJournaledBackup(env, inventory, socket); err != nil {
		t.Fatalf("retry = %v", err)
	}
	got, err := os.ReadFile(filepath.Clean(socket))
	if err != nil || string(got) != "operator\n" {
		t.Fatalf("restored socket = %q, %v", got, err)
	}
}

func TestRestoreJournalWriteFailureKeepsArchivedBackup(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	dir := t.TempDir()
	inventory := filepath.Join(dir, "published-services.json")
	socket := filepath.Join(dir, "unit.socket")
	if err := os.WriteFile(socket, []byte("managed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(socket+".bak", []byte("operator\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, "unit.socket.bak.archived-older")
	if err := os.WriteFile(archive, []byte("older\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rememberArchivedBackup(env, filepath.Clean(socket)+".bak", archive)
	journal := doorwayRestoreJournalPath(inventory)
	originalWrite := env.writeFile
	env.writeFile = func(path string, contents []byte, mode os.FileMode) error {
		if path == journal {
			return errors.New("journal write failed")
		}
		return originalWrite(path, contents, mode)
	}

	if err := restoreJournaledBackup(env, inventory, socket); err == nil || !strings.Contains(err.Error(), "journal write failed") {
		t.Fatalf("restore = %v, want the journal write failure", err)
	}
	kept := env.archivedBackups[filepath.Clean(socket)+".bak"]
	if len(kept) != 1 {
		t.Fatalf("archived backups = %v", env.archivedBackups)
	}
	older, err := os.ReadFile(filepath.Clean(kept[0]))
	if err != nil || string(older) != "older\n" {
		t.Fatalf("archived backup = %q, %v", older, err)
	}
	env.restoredBackups = nil
	env.writeFile = originalWrite
	if err := restoreJournaledBackup(env, inventory, socket); err != nil {
		t.Fatalf("retry = %v", err)
	}
	got, err := os.ReadFile(filepath.Clean(socket))
	if err != nil || string(got) != "operator\n" {
		t.Fatalf("restored socket = %q, %v", got, err)
	}
	bak, err := os.ReadFile(filepath.Clean(socket) + ".bak")
	if err != nil || string(bak) != "older\n" {
		t.Fatalf("older backup after retry = %q, %v", bak, err)
	}
}

func TestRestoreJournalWriteAndBackupFailureKeepsOperatorBytes(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	dir := t.TempDir()
	inventory := filepath.Join(dir, "published-services.json")
	socket := filepath.Join(dir, "unit.socket")
	if err := os.WriteFile(socket, []byte("managed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(socket+".bak", []byte("operator\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env.writeFile = func(string, []byte, os.FileMode) error {
		return errors.New("write failed")
	}

	if err := restoreJournaledBackup(env, inventory, socket); err == nil || !strings.Contains(err.Error(), "record restored doorway file") {
		t.Fatalf("restore = %v, want the journal write failure", err)
	}
	parked, err := os.ReadFile(filepath.Clean(socket) + ".bak")
	if err != nil || string(parked) != "operator\n" {
		t.Fatalf("parked backup = %q, %v", parked, err)
	}
	env.restoredBackups = nil
	env.archivedBackups = nil
	if err := restoreJournaledBackup(env, inventory, socket); err == nil {
		t.Fatal("retry with writes still failing returned success")
	}
	parked, err = os.ReadFile(filepath.Clean(socket) + ".bak")
	if err != nil || string(parked) != "operator\n" {
		t.Fatalf("backup after failed retry = %q, %v", parked, err)
	}
	if _, statErr := os.Stat(socket); !errors.Is(statErr, os.ErrNotExist) {
		body, _ := os.ReadFile(filepath.Clean(socket))
		if string(body) != "operator\n" {
			t.Fatalf("retry deleted the restored bytes: %q, %v", body, statErr)
		}
	}
}

func TestNoteForgottenDoorwayKeepsCommittedJournalRemoval(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	dir := t.TempDir()
	inventory := filepath.Join(dir, "published-services.json")
	socket := filepath.Join(dir, "unit.socket")
	other := filepath.Join(dir, "other.socket")
	journal := doorwayRestoreJournalPath(inventory)
	if err := os.WriteFile(journal, []byte(filepath.Clean(socket)+"\n"+other+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	originalWrite := env.writeFile
	env.writeFile = func(path string, contents []byte, mode os.FileMode) error {
		if path != journal {
			return originalWrite(path, contents, mode)
		}
		if err := originalWrite(path, contents, mode); err != nil {
			return err
		}
		return errors.New("journal sync failed")
	}

	var forgotten []string
	if err := noteForgottenDoorway(env, inventory, socket, &forgotten); err == nil || !strings.Contains(err.Error(), "journal sync failed") {
		t.Fatalf("forget = %v", err)
	}
	if len(forgotten) != 1 || forgotten[0] != filepath.Clean(socket) {
		t.Fatalf("forgotten = %v", forgotten)
	}
	data, err := os.ReadFile(filepath.Clean(journal))
	if err != nil || strings.Contains(string(data), filepath.Clean(socket)) {
		t.Fatalf("committed journal still lists the removed path: %q, %v", data, err)
	}
	if err := restoreForgottenDoorway(env, inventory, socket, forgotten); err != nil && !strings.Contains(err.Error(), "journal sync failed") {
		t.Fatalf("restore entry = %v", err)
	}
	data, err = os.ReadFile(filepath.Clean(journal))
	if err != nil || !strings.Contains(string(data), filepath.Clean(socket)) {
		t.Fatalf("journal after undo = %q, %v", data, err)
	}
}

func TestInstallPublishedServiceJournalErrorRestoresUnit(t *testing.T) {
	env, _ := publishedInstallEnv(t, publishedTestConfig)
	unitDir := filepath.Dir(env.proxyForwarderSocketPath)
	socket := filepath.Join(unitDir, "pipelock-published-viewer.socket")
	if err := os.WriteFile(socket, []byte("operator\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	recordPath := publishedServiceRecordPath(env.loopbackForwarderInvPath)
	journal := doorwayRestoreJournalPath(recordPath)
	if err := os.MkdirAll(filepath.Dir(journal), 0o750); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(unitDir, "other-kept.socket")
	if err := os.WriteFile(journal, []byte(filepath.Clean(socket)+"\n"+other+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	originalWrite := env.writeFile
	env.writeFile = func(path string, contents []byte, mode os.FileMode) error {
		if path == journal {
			return errors.New("journal write failed")
		}
		return originalWrite(path, contents, mode)
	}

	install := stepInstallPublishedServices(nil)
	applied, err := install.apply(context.Background(), env)
	if err == nil || !strings.Contains(err.Error(), "journal write failed") {
		t.Fatalf("install = %v, want the journal write failure", err)
	}
	if !applied {
		t.Fatal("written unit was left outside the undo set")
	}
	if undoErr := install.undo(context.Background(), env); undoErr != nil {
		t.Fatalf("undo = %v", undoErr)
	}
	got, err := os.ReadFile(filepath.Clean(socket))
	if err != nil || string(got) != "operator\n" {
		t.Fatalf("socket after undo = %q, %v", got, err)
	}
	data, err := os.ReadFile(filepath.Clean(journal))
	if err != nil || !strings.Contains(string(data), filepath.Clean(socket)) {
		t.Fatalf("journal = %q, %v", data, err)
	}
}

func TestInstallPublishedRecordJournalErrorRestoresRecord(t *testing.T) {
	env, _ := publishedInstallEnv(t, publishedTestConfig)
	recordPath := publishedServiceRecordPath(env.loopbackForwarderInvPath)
	previous := "{\"services\":[]}\n"
	if err := os.MkdirAll(filepath.Dir(recordPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(recordPath, []byte(previous), 0o600); err != nil {
		t.Fatal(err)
	}
	journal := doorwayRestoreJournalPath(recordPath)
	other := recordPath + ".other"
	if err := os.WriteFile(journal, []byte(filepath.Clean(recordPath)+"\n"+other+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	originalWrite := env.writeFile
	env.writeFile = func(path string, contents []byte, mode os.FileMode) error {
		if path == journal {
			return errors.New("journal write failed")
		}
		return originalWrite(path, contents, mode)
	}

	install := stepInstallPublishedServices(nil)
	applied, err := install.apply(context.Background(), env)
	if err == nil || !strings.Contains(err.Error(), "journal write failed") {
		t.Fatalf("install = %v, want the journal write failure", err)
	}
	if !applied {
		t.Fatal("written record was left outside the undo set")
	}
	if undoErr := install.undo(context.Background(), env); undoErr != nil {
		t.Fatalf("undo = %v", undoErr)
	}
	got, err := os.ReadFile(filepath.Clean(recordPath))
	if err != nil || string(got) != previous {
		t.Fatalf("record after undo = %q, %v", got, err)
	}
}

func TestInstallPublishedServiceUndoRestoresJournalEntry(t *testing.T) {
	env, _ := publishedInstallEnv(t, publishedTestConfig)
	unitDir := filepath.Dir(env.proxyForwarderSocketPath)
	socket := filepath.Join(unitDir, "pipelock-published-viewer.socket")
	if err := os.WriteFile(socket, []byte("operator\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	recordPath := publishedServiceRecordPath(env.loopbackForwarderInvPath)
	journal := doorwayRestoreJournalPath(recordPath)
	if err := os.MkdirAll(filepath.Dir(journal), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(journal, []byte(filepath.Clean(socket)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	later := step{
		name:  "later-failure",
		apply: func(context.Context, *installEnv) (bool, error) { return false, errors.New("later failed") },
	}
	_, err := runSteps(context.Background(), env, env.out, []step{stepInstallPublishedServices(nil), later})
	if err == nil || !strings.Contains(err.Error(), "later failed") {
		t.Fatalf("install = %v", err)
	}
	got, err := os.ReadFile(filepath.Clean(socket))
	if err != nil || string(got) != "operator\n" {
		t.Fatalf("socket after undo = %q, %v", got, err)
	}
	data, err := os.ReadFile(filepath.Clean(journal))
	if err != nil || !strings.Contains(string(data), filepath.Clean(socket)) {
		t.Fatalf("journal after undo = %q, %v", data, err)
	}
}

func TestInstallPublishedServiceUndoLeavesUnjournaledPath(t *testing.T) {
	env, _ := publishedInstallEnv(t, publishedTestConfig)
	unitDir := filepath.Dir(env.proxyForwarderSocketPath)
	socket := filepath.Join(unitDir, "pipelock-published-viewer.socket")
	if err := os.WriteFile(socket, []byte("operator\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	recordPath := publishedServiceRecordPath(env.loopbackForwarderInvPath)
	journal := doorwayRestoreJournalPath(recordPath)
	if err := os.MkdirAll(filepath.Dir(journal), 0o750); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(unitDir, "other-kept.socket")
	if err := os.WriteFile(journal, []byte(other+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	later := step{
		name:  "later-failure",
		apply: func(context.Context, *installEnv) (bool, error) { return false, errors.New("later failed") },
	}
	_, err := runSteps(context.Background(), env, env.out, []step{stepInstallPublishedServices(nil), later})
	if err == nil || !strings.Contains(err.Error(), "later failed") {
		t.Fatalf("install = %v", err)
	}
	got, err := os.ReadFile(filepath.Clean(socket))
	if err != nil || string(got) != "operator\n" {
		t.Fatalf("socket after undo = %q, %v", got, err)
	}
	data, err := os.ReadFile(filepath.Clean(journal))
	if err != nil {
		t.Fatalf("journal = %v", err)
	}
	if strings.Contains(string(data), filepath.Clean(socket)) || !strings.Contains(string(data), other) {
		t.Fatalf("journal = %s", data)
	}
}

func TestInstallPublishedUndoRecordsJournalWhenArchiveRestoreFails(t *testing.T) {
	env, _ := publishedInstallEnv(t, publishedTestConfig)
	unitDir := filepath.Dir(env.proxyForwarderSocketPath)
	socket := filepath.Join(unitDir, "pipelock-published-viewer.socket")
	if err := os.WriteFile(socket, []byte("operator\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(socket+".bak", []byte("older\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	recordPath := publishedServiceRecordPath(env.loopbackForwarderInvPath)
	journal := doorwayRestoreJournalPath(recordPath)
	if err := os.MkdirAll(filepath.Dir(journal), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(journal, []byte(filepath.Clean(socket)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	install := stepInstallPublishedServices(nil)
	if _, err := install.apply(context.Background(), env); err != nil {
		t.Fatalf("install = %v", err)
	}
	originalRename := env.rename
	env.rename = func(oldPath, newPath string) error {
		if strings.Contains(oldPath, ".archived") && strings.HasSuffix(newPath, ".bak") {
			return errors.New("archive restore failed")
		}
		return originalRename(oldPath, newPath)
	}
	if err := install.undo(context.Background(), env); err == nil || !strings.Contains(err.Error(), "archive restore failed") {
		t.Fatalf("undo = %v", err)
	}
	got, err := os.ReadFile(filepath.Clean(socket))
	if err != nil || string(got) != "operator\n" {
		t.Fatalf("socket after undo = %q, %v", got, err)
	}
	data, err := os.ReadFile(filepath.Clean(journal))
	if err != nil || !strings.Contains(string(data), filepath.Clean(socket)) {
		t.Fatalf("journal after undo = %q, %v", data, err)
	}
	env.restoredBackups = nil
	env.archivedBackups = nil
	env.rename = originalRename
	if err := restoreJournaledBackup(env, recordPath, socket); err != nil {
		t.Fatalf("later removal = %v", err)
	}
	got, err = os.ReadFile(filepath.Clean(socket))
	if err != nil || string(got) != "operator\n" {
		t.Fatalf("socket after later removal = %q, %v", got, err)
	}
}

func TestRevokeSkipsJournaledPublishedRestore(t *testing.T) {
	env, _ := publishedInstallEnv(t, "containment:\n  published_services: []\n")
	unitDir := filepath.Dir(env.proxyForwarderSocketPath)
	socket := filepath.Join(unitDir, "pipelock-published-viewer.socket")
	service := filepath.Join(unitDir, "pipelock-published-viewer.service")
	if err := os.WriteFile(socket, []byte("operator\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(service, []byte("managed-service\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	recordPath := publishedServiceRecordPath(env.loopbackForwarderInvPath)
	records, err := encodePublishedServiceRecords(desiredPublishedServices([]config.ContainmentPublishedService{publishedTestService()}))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(recordPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(recordPath, records, 0o600); err != nil {
		t.Fatal(err)
	}
	journal := doorwayRestoreJournalPath(recordPath)
	if err := os.WriteFile(journal, []byte(filepath.Clean(socket)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := stepInstallPublishedServices(nil).apply(context.Background(), env); err != nil {
		t.Fatalf("install = %v", err)
	}
	got, err := os.ReadFile(filepath.Clean(socket))
	if err != nil || string(got) != "operator\n" {
		t.Fatalf("journaled socket = %q, %v", got, err)
	}
	if _, statErr := os.Stat(service); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("unjournaled service = %v", statErr)
	}
}

func TestInstallPublishedServiceDropsStaleRestoreJournal(t *testing.T) {
	env, _ := publishedInstallEnv(t, publishedTestConfig)
	unitDir := filepath.Dir(env.proxyForwarderSocketPath)
	socket := filepath.Join(unitDir, "pipelock-published-viewer.socket")
	if err := os.WriteFile(socket, []byte("operator\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	recordPath := publishedServiceRecordPath(env.loopbackForwarderInvPath)
	journal := doorwayRestoreJournalPath(recordPath)
	if err := os.MkdirAll(filepath.Dir(journal), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(journal, []byte(filepath.Clean(socket)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := stepInstallPublishedServices(nil).apply(context.Background(), env); err != nil {
		t.Fatalf("install = %v", err)
	}
	if data, err := os.ReadFile(filepath.Clean(journal)); err == nil && strings.Contains(string(data), filepath.Clean(socket)) {
		t.Fatalf("journal still lists the rewritten unit: %s", data)
	}
	env.restoredBackups = nil
	env.archivedBackups = nil
	if err := restoreJournaledBackup(env, recordPath, socket); err != nil {
		t.Fatalf("restore after reinstall = %v", err)
	}
	got, err := os.ReadFile(filepath.Clean(socket))
	if err != nil || string(got) != "operator\n" {
		t.Fatalf("restored socket = %q, %v", got, err)
	}
}

func TestRemovePublishedServicesKeepsJournalWhenRecordRestoreFails(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	if err := os.MkdirAll(filepath.Dir(env.loopbackForwarderInvPath), 0o750); err != nil {
		t.Fatal(err)
	}
	recordPath := publishedServiceRecordPath(env.loopbackForwarderInvPath)
	body := "{\"services\":[{\"unit\":\"pipelock-published-viewer\",\"name\":\"viewer\",\"agent_port\":5900,\"operator_user\":\"operator\",\"owner\":\"ops\",\"reason\":\"watch the agent display\",\"expires_at\":\"2099-01-01T00:00:00Z\"}]}\n"
	if err := os.WriteFile(recordPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	unitDir := filepath.Dir(env.proxyForwarderSocketPath)
	socket := filepath.Join(unitDir, "pipelock-published-viewer.socket")
	service := filepath.Join(unitDir, "pipelock-published-viewer.service")
	if err := os.MkdirAll(unitDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(socket, []byte("managed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(socket+".bak", []byte("operator\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(service, []byte("managed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(service+".bak", []byte("operator-service\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	originalRemove := env.removeFile
	env.removeFile = func(path string) error {
		if path == recordPath {
			return errors.New("record restore failed")
		}
		return originalRemove(path)
	}

	if err := removePublishedServices(context.Background(), env); err == nil || !strings.Contains(err.Error(), "record restore failed") {
		t.Fatalf("first removal = %v, want the record restore failure", err)
	}
	if _, err := os.Stat(doorwayRestoreJournalPath(recordPath)); err != nil {
		t.Fatalf("restore journal = %v", err)
	}
	env.restoredBackups = nil
	env.archivedBackups = nil
	if err := removePublishedServices(context.Background(), env); err == nil || !strings.Contains(err.Error(), "record restore failed") {
		t.Fatalf("retry = %v, want the same record restore failure", err)
	}
	got, err := os.ReadFile(filepath.Clean(socket))
	if err != nil || string(got) != "operator\n" {
		t.Fatalf("restored socket after retry = %q, %v", got, err)
	}
}

func TestFinishDoorwayInventoryRestoreStatErrorKeepsFile(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	inventory := filepath.Join(t.TempDir(), "published-services.json")
	if err := os.WriteFile(inventory+".bak", []byte("operator-record\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	statErr := errors.New("stat failed")
	failed := false
	realLstat := env.lstat
	env.lstat = func(path string) (os.FileInfo, error) {
		if !failed && filepath.Clean(path) == filepath.Clean(inventory) {
			if _, err := os.Lstat(path); err == nil {
				failed = true
				return nil, statErr
			}
		}
		return realLstat(path)
	}

	if err := finishDoorwayInventoryRestore(env, inventory); err == nil || !errors.Is(err, statErr) {
		t.Fatalf("finish = %v, want the stat error", err)
	}
	got, err := os.ReadFile(filepath.Clean(inventory))
	if err != nil || string(got) != "operator-record\n" {
		t.Fatalf("inventory after stat error = %q, %v", got, err)
	}

	retry := *env
	retry.restoredBackups = nil
	retry.archivedBackups = nil
	retry.lstat = os.Lstat
	if err := finishDoorwayInventoryRestore(&retry, inventory); err != nil {
		t.Fatalf("retry = %v", err)
	}
	got, err = os.ReadFile(filepath.Clean(inventory))
	if err != nil || string(got) != "operator-record\n" {
		t.Fatalf("inventory after retry = %q, %v", got, err)
	}
}

func TestInstallPublishedServicesRollbackOnLaterFailure(t *testing.T) {
	env, runner := publishedInstallEnv(t, publishedTestConfig)
	unitDir := filepath.Dir(env.proxyForwarderSocketPath)
	laterFailure := step{
		name:  "later-failure",
		apply: func(context.Context, *installEnv) (bool, error) { return false, errors.New("boom") },
	}
	if _, err := runSteps(context.Background(), env, env.out, []step{stepInstallPublishedServices(nil), laterFailure}); err == nil {
		t.Fatal("expected the later step to fail the install")
	}
	for _, name := range []string{"pipelock-published-viewer.socket", "pipelock-published-viewer.service"} {
		if _, err := os.Stat(filepath.Join(unitDir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s survived rollback: %v", name, err)
		}
	}
	if _, err := os.Stat(publishedServiceRecordPath(env.loopbackForwarderInvPath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("record file survived rollback: %v", err)
	}
	if !runnerSaw(runner, "systemctl stop pipelock-published-viewer.socket") {
		t.Fatalf("rollback did not stop the endpoint it started: %v", runner.calls)
	}
}

func TestInstallPublishedServicesUnconfiguredLeavesNoState(t *testing.T) {
	env, runner := publishedInstallEnv(t, "mode: balanced\n")
	changed, err := stepInstallPublishedServices(nil).apply(context.Background(), env)
	if err != nil || changed || len(runner.calls) != 0 {
		t.Fatalf("unconfigured host: changed=%v err=%v calls=%v", changed, err, runner.calls)
	}
	if _, err := os.Stat(publishedServiceRecordPath(env.loopbackForwarderInvPath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unconfigured host got a record file: %v", err)
	}
}

func TestInstallPublishedServicesRefusesBadOperators(t *testing.T) {
	for _, tc := range []struct{ user, want string }{
		{"pipelock-agent", "contained agent account"},
		{"nobody-here", "does not exist"},
	} {
		env, _ := publishedInstallEnv(t, strings.Replace(publishedTestConfig, "operator_user: operator", "operator_user: "+tc.user, 1))
		if _, err := stepInstallPublishedServices(nil).apply(context.Background(), env); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("operator %s: err=%v want %q", tc.user, err, tc.want)
		}
	}
}

func TestInstallPublishedServicesDropsExpiredDeclaration(t *testing.T) {
	env, runner := publishedInstallEnv(t, expiredPublishedTestConfig(t))
	changed, err := stepInstallPublishedServices(nil).apply(context.Background(), env)
	if err != nil || changed || len(runner.calls) != 0 {
		t.Fatalf("an expired publication is a lapsed grant and must not fail install or publish anything: changed=%v err=%v calls=%v", changed, err, runner.calls)
	}
	if _, statErr := os.Stat(filepath.Join(filepath.Dir(env.proxyForwarderSocketPath), "pipelock-published-viewer.socket")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expired publication was rendered: %v", statErr)
	}
}

func TestInstallPublishedServicesStillRefusesMalformedExpiredEntry(t *testing.T) {
	body := strings.Replace(expiredPublishedTestConfig(t), "operator_user: operator", "operator_user: Not A User", 1)
	env, _ := publishedInstallEnv(t, body)
	if _, err := stepInstallPublishedServices(nil).apply(context.Background(), env); err == nil || !strings.Contains(err.Error(), "operator_user") {
		t.Fatalf("a malformed entry must still fail closed even when it is also expired: err=%v", err)
	}
}

func TestReloadDropsOnlyExpiredPublications(t *testing.T) {
	var warned []string
	two := publishedTestConfig +
		"    - name: console\n      agent_port: 5901\n      operator_user: operator\n" +
		"      owner: ops\n      reason: second\n      expires_at: \"" + expiredLoopbackTestStamp + "\"\n"
	env := &nftReloadEnv{
		configPath: "/etc/pipelock/pipelock.yaml",
		readFile:   func(string) ([]byte, error) { return []byte(two), nil },
		now:        func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) },
		warn:       func(m string) { warned = append(warned, m) },
	}
	got := reconcileDeclaredContainmentPublishedServicesForReload(env, 8888)
	if len(got) != 1 || got[0].Name != "viewer" {
		t.Fatalf("effective publications = %+v, want only the unexpired viewer", got)
	}
	if len(warned) != 1 || !strings.Contains(warned[0], "console") || !strings.Contains(warned[0], "expired") {
		t.Fatalf("warnings = %v, want one naming the expired console publication", warned)
	}
}

func TestReloadClosesPublicationsOnUnhonorableDeclaration(t *testing.T) {
	var warned []string
	env := &nftReloadEnv{
		configPath: "/etc/pipelock/pipelock.yaml",
		readFile: func(string) ([]byte, error) {
			return []byte(strings.Replace(publishedTestConfig, "operator_user: operator", "operator_user: Not A User", 1)), nil
		},
		now:  func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) },
		warn: func(m string) { warned = append(warned, m) },
	}
	if got := reconcileDeclaredContainmentPublishedServicesForReload(env, 8888); got != nil {
		t.Fatalf("malformed publication must reconcile to none, got %+v", got)
	}
	if len(warned) != 1 || !strings.Contains(warned[0], "closing every published service") {
		t.Fatalf("warnings = %v", warned)
	}
	env.readFile = func(string) ([]byte, error) { return []byte(publishedTestConfig), nil }
	if got := reconcileDeclaredContainmentPublishedServicesForReload(env, 8888); len(got) != 1 {
		t.Fatalf("current publication dropped: %+v", got)
	}
}

func TestReloadReconcilesPublicationsEvenWhenLoopbackFails(t *testing.T) {
	var published []config.ContainmentPublishedService
	called := false
	env := &nftReloadEnv{
		reconcileForwarders: func(context.Context, int, []config.ContainmentLoopbackService) error {
			return errors.New("forwarder failed")
		},
		reconcilePublished: func(_ context.Context, services []config.ContainmentPublishedService) error {
			called = true
			published = services
			return nil
		},
	}
	err := reconcileNamespaceDoorways(context.Background(), env, defaultProxyPort, nil, nil)
	if err == nil || !called || published != nil {
		t.Fatalf("err=%v called=%v published=%v", err, called, published)
	}
}

// publishedProbeFixture builds a probeEnv whose unit files and records are
// exactly what install renders, backed by a real listening unix socket for
// the owner/mode check and a /proc/net/tcp body in the kernel's format.
type publishedProbeFixture struct {
	env        *probeEnv
	files      map[string]string
	states     map[string]string
	socketPath string
	tcp        string
	relayNS    string
}

const (
	publishedTestHolderPID = 4242
	publishedTestRelayPID  = 4343
	publishedTestAgentNS   = "net:[4026532001]"
	publishedTestTCPHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	publishedTestListen    = "   0: 0100007F:170C 00000000:0000 0A 00000000:00000000 00:00000000 00000000   987        0 41234 1 0000000000000000 100 0 0 10 0\n"
)

// shortSocketDir returns a directory whose socket paths fit the kernel's
// sun_path limit (108 bytes including the NUL). t.TempDir honors TMPDIR, and a
// deep TMPDIR plus a long subtest name makes bind fail with EINVAL, so fall
// back to a short directory under /tmp in that case.
func shortSocketDir(t *testing.T, name string) string {
	t.Helper()
	const sunPathBudget = 100
	dir := t.TempDir()
	if len(filepath.Join(dir, name)) <= sunPathBudget {
		return dir
	}
	short, err := os.MkdirTemp("/tmp", "plk-pub-")
	if err != nil {
		t.Fatalf("mkdir short socket dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })
	return short
}

func newPublishedProbeFixture(t *testing.T) *publishedProbeFixture {
	t.Helper()
	socketPath := filepath.Join(shortSocketDir(t, "viewer.sock"), "viewer.sock")
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	if err := os.Chmod(socketPath, 0o600); err != nil {
		t.Fatal(err)
	}
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	fx := &publishedProbeFixture{
		files:      map[string]string{},
		states:     map[string]string{},
		socketPath: socketPath,
		tcp:        publishedTestTCPHeader + publishedTestListen,
		relayNS:    publishedTestAgentNS,
	}
	env := &probeEnv{
		configPath:               "/etc/pipelock/pipelock.yaml",
		loopbackForwarderInvPath: "/etc/pipelock/contain/loopback-forwarders.json",
		proxyForwarderSocketPath: "/etc/systemd/system/pipelock-agent-proxy.socket",
		pipelockTarget:           "/usr/local/bin/pipelock",
		proxyUserName:            "pipelock-proxy",
		port:                     8888,
		procRoot:                 "/proc",
	}
	fx.files[env.configPath] = publishedTestConfig
	svc := publishedTestService()
	records, err := encodePublishedServiceRecords(desiredPublishedServices([]config.ContainmentPublishedService{svc}))
	if err != nil {
		t.Fatal(err)
	}
	fx.files[publishedServiceRecordPath(env.loopbackForwarderInvPath)] = string(records)
	for _, item := range publishedServiceFiles(filepath.Dir(env.proxyForwarderSocketPath), env.pipelockTarget, env.proxyUserName, svc) {
		fx.files[item.path] = item.body
	}
	fx.states["is-enabled pipelock-published-viewer.socket"] = "enabled"
	fx.states["is-active pipelock-published-viewer.socket"] = "active"
	fx.states["is-active pipelock-published-viewer.service"] = "inactive"
	fx.states["show pipelock-published-viewer.service --property=MainPID --value"] = strconv.Itoa(publishedTestRelayPID)
	env.readFile = func(path string) ([]byte, error) {
		if path == "/proc/"+strconv.Itoa(publishedTestHolderPID)+"/net/tcp" {
			return []byte(fx.tcp), nil
		}
		if path == "/proc/"+strconv.Itoa(publishedTestHolderPID)+"/net/tcp6" {
			return []byte(publishedTestTCPHeader), nil
		}
		body, ok := fx.files[path]
		if !ok {
			return nil, os.ErrNotExist
		}
		return []byte(body), nil
	}
	env.runCmd = func(_ context.Context, _ string, args ...string) (string, int, error) {
		state, ok := fx.states[strings.Join(args, " ")]
		if !ok {
			return "", 1, errors.New("unexpected systemctl call " + strings.Join(args, " "))
		}
		code := 0
		if state != "active" && state != "enabled" && !strings.HasPrefix(args[0], "show") {
			code = 3
		}
		return state + "\n", code, nil
	}
	env.stat = func(path string) (os.FileInfo, error) {
		if path == svc.EffectiveHostSocket() {
			return os.Stat(fx.socketPath)
		}
		return nil, os.ErrNotExist
	}
	env.lookupUser = func(name string) (*user.User, error) {
		if name == "operator" {
			return &user.User{Uid: me.Uid, Gid: me.Gid, Username: name}, nil
		}
		return nil, user.UnknownUserError(name)
	}
	env.readLink = func(path string) (string, error) {
		if path == "/proc/"+strconv.Itoa(publishedTestRelayPID)+"/ns/net" {
			return fx.relayNS, nil
		}
		return "", os.ErrNotExist
	}
	fx.env = env
	return fx
}

func (fx *publishedProbeFixture) probe() (string, string) {
	return probePublishedServices(context.Background(), fx.env, publishedTestHolderPID, publishedTestAgentNS)
}

func TestProbePublishedServicesOutcomes(t *testing.T) {
	// Positive control: the untouched fixture passes.
	if status, detail := newPublishedProbeFixture(t).probe(); status != statusPass {
		t.Fatalf("healthy publication: %s %s", status, detail)
	}
	tests := []struct {
		name   string
		mutate func(*publishedProbeFixture)
		want   string
	}{
		{"absent listener", func(fx *publishedProbeFixture) { fx.tcp = publishedTestTCPHeader }, "absent listener"},
		{"listener on another port", func(fx *publishedProbeFixture) {
			fx.tcp = publishedTestTCPHeader + strings.Replace(publishedTestListen, ":170C", ":170D", 1)
		}, "absent listener"},
		{"connected but not listening", func(fx *publishedProbeFixture) {
			fx.tcp = publishedTestTCPHeader + strings.Replace(publishedTestListen, " 0A ", " 01 ", 1)
		}, "absent listener"},
		{"listener state unreadable", func(fx *publishedProbeFixture) {
			read := fx.env.readFile
			fx.env.readFile = func(path string) ([]byte, error) {
				if strings.HasSuffix(path, "/net/tcp") {
					return nil, errors.New("permission denied")
				}
				return read(path)
			}
		}, "agent listener state unknown"},
		{"endpoint inactive", func(fx *publishedProbeFixture) { fx.states["is-active pipelock-published-viewer.socket"] = "failed" }, "bridge failed: endpoint"},
		{"endpoint not enabled", func(fx *publishedProbeFixture) {
			fx.states["is-enabled pipelock-published-viewer.socket"] = "enabled-runtime"
		}, "not persistently enabled"},
		{"relay failed", func(fx *publishedProbeFixture) { fx.states["is-active pipelock-published-viewer.service"] = "failed" }, "bridge failed: relay"},
		{"relay unknown state", func(fx *publishedProbeFixture) {
			fx.states["is-active pipelock-published-viewer.service"] = "reloading"
		}, "unrecognized state"},
		{"endpoint missing", func(fx *publishedProbeFixture) {
			fx.env.stat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
		}, "bridge failed: endpoint"},
		{"endpoint world connectable", func(fx *publishedProbeFixture) {
			if err := os.Chmod(fx.socketPath, 0o666); err != nil {
				t.Fatal(err)
			}
		}, "access denied"},
		{"endpoint owned by someone else", func(fx *publishedProbeFixture) {
			fx.env.lookupUser = func(name string) (*user.User, error) { return &user.User{Uid: "4000000", Username: name}, nil }
		}, "access denied"},
		{"endpoint is a regular file", func(fx *publishedProbeFixture) {
			plain := filepath.Join(t.TempDir(), "plain")
			if err := os.WriteFile(plain, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			fx.env.stat = func(string) (os.FileInfo, error) { return os.Stat(plain) }
		}, "access denied"},
		{"relay in the wrong namespace", func(fx *publishedProbeFixture) {
			fx.states["is-active pipelock-published-viewer.service"] = "active"
			fx.relayNS = "net:[4026531840]"
		}, "wrong namespace"},
		{"relay namespace unreadable", func(fx *publishedProbeFixture) {
			fx.states["is-active pipelock-published-viewer.service"] = "active"
			fx.env.readLink = func(string) (string, error) { return "", errors.New("gone") }
		}, "namespace unknown"},
		{"drifted relay unit", func(fx *publishedProbeFixture) {
			for path, body := range fx.files {
				if strings.HasSuffix(path, "pipelock-published-viewer.service") {
					fx.files[path] = strings.Replace(body, "User=pipelock-proxy", "User=pipelock-agent", 1)
				}
			}
		}, "missing or drifted"},
		{"records missing while declared", func(fx *publishedProbeFixture) {
			delete(fx.files, publishedServiceRecordPath(fx.env.loopbackForwarderInvPath))
		}, "published service records"},
		{"records stale after removal from config", func(fx *publishedProbeFixture) {
			fx.files[fx.env.configPath] = "mode: balanced\n"
		}, "do not match"},
		{"expired declaration", func(fx *publishedProbeFixture) {
			fx.files[fx.env.configPath] = expiredPublishedTestConfig(t)
		}, "cannot be honored"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fx := newPublishedProbeFixture(t)
			tt.mutate(fx)
			status, detail := fx.probe()
			if status == statusPass || !strings.Contains(detail, tt.want) {
				t.Fatalf("status=%s detail=%q, want FAIL containing %q", status, detail, tt.want)
			}
		})
	}
}

func TestProbePublishedServicesDescribesEndpointAccess(t *testing.T) {
	unix := newPublishedProbeFixture(t)
	if status, detail := unix.probe(); status != statusPass || !strings.Contains(detail, "admit only their operator") {
		t.Fatalf("Unix access detail: %s %q", status, detail)
	}
	tcp := newPublishedProbeFixture(t)
	svc := publishedTestService()
	svc.HostListen = "127.0.0.1:15900"
	tcp.files[tcp.env.configPath] = strings.Replace(publishedTestConfig, "      operator_user: operator\n", "      operator_user: operator\n      host_listen: 127.0.0.1:15900\n", 1)
	records, err := encodePublishedServiceRecords(desiredPublishedServices([]config.ContainmentPublishedService{svc}))
	if err != nil {
		t.Fatal(err)
	}
	tcp.files[publishedServiceRecordPath(tcp.env.loopbackForwarderInvPath)] = string(records)
	for _, item := range publishedServiceFiles(filepath.Dir(tcp.env.proxyForwarderSocketPath), tcp.env.pipelockTarget, tcp.env.proxyUserName, svc) {
		tcp.files[item.path] = item.body
	}
	tcp.states["is-enabled pipelock-published-viewer-tcp.socket"] = "enabled"
	tcp.states["is-active pipelock-published-viewer-tcp.socket"] = "active"
	if status, detail := tcp.probe(); status != statusPass || !strings.Contains(detail, "any local account on the host") {
		t.Fatalf("TCP access detail: %s %q", status, detail)
	}
}

func TestProbePublishedServicesUnconfiguredPasses(t *testing.T) {
	fx := newPublishedProbeFixture(t)
	fx.files = map[string]string{fx.env.configPath: "mode: balanced\n"}
	if status, detail := fx.probe(); status != statusPass || !strings.Contains(detail, "no published services") {
		t.Fatalf("unconfigured: %s %s", status, detail)
	}
}

// TestAgentNamespaceListensRealProcTable reads the kernel's own socket table
// for this process rather than a hand-written fixture, so the parser is
// checked against the real producer.
func TestAgentNamespaceListensRealProcTable(t *testing.T) {
	if _, err := os.Stat("/proc/self/net/tcp"); err != nil {
		t.Skip("no /proc socket table on this platform")
	}
	ln := testport.ListenOn(t, "127.0.0.1") // looked up below after it closes
	port := ln.Addr().(*net.TCPAddr).Port
	env := &probeEnv{readFile: os.ReadFile}
	got, err := agentNamespaceListens(env, os.Getpid(), "127.0.0.1", port)
	if err != nil || !got {
		t.Fatalf("live listener on %d not found: %v %v", port, got, err)
	}
	_ = ln.Close()
	got, err = agentNamespaceListens(env, os.Getpid(), "127.0.0.1", port)
	if err != nil || got {
		t.Fatalf("closed listener on %d still reported: %v %v", port, got, err)
	}
	if _, err := agentNamespaceListens(env, 1, "127.0.0.1", port); err == nil {
		t.Fatal("pid 1 must be refused as a namespace holder")
	}
}

func TestAgentNamespaceListensRejectsIPv6OnlyWildcardForIPv4(t *testing.T) {
	// Use a fixed socket-table snapshot. A live IPv4 port can be claimed
	// between probing it and reading /proc, even while the IPv6 listener lives.
	const port = 9000
	env := &probeEnv{readFile: func(path string) ([]byte, error) {
		if strings.HasSuffix(path, "/tcp6") {
			return []byte("header\n  0: 00000000000000000000000000000000:2328 00000000000000000000000000000000:0000 0A\n"), nil
		}
		return []byte("header\n"), nil
	}}
	got, probeErr := agentNamespaceListens(env, 4242, "127.0.0.1", port)
	if probeErr != nil || got {
		t.Fatalf("IPv6-only wildcard reported as IPv4 listener: got=%t err=%v", got, probeErr)
	}
}

func TestAgentNamespaceListensIPv4WildcardFamilies(t *testing.T) {
	const port = 9000
	tcp6 := "  0: 00000000000000000000000000000000:2328 00000000000000000000000000000000:0000 0A\n"
	tcp := "  0: 00000000:2328 00000000:0000 0A\n"
	env := &probeEnv{readFile: func(path string) ([]byte, error) {
		if strings.HasSuffix(path, "/tcp6") {
			return []byte("header\n" + tcp6), nil
		}
		return []byte("header\n"), nil
	}}
	got, err := agentNamespaceListens(env, 4242, "127.0.0.1", port)
	if err != nil || got {
		t.Fatalf("IPv6 wildcard with unknown per-socket V6ONLY = %v, %v; want false, nil", got, err)
	}
	env.readFile = func(path string) ([]byte, error) {
		if strings.HasSuffix(path, "/tcp") {
			return []byte("header\n" + tcp), nil
		}
		return []byte("header\n"), nil
	}
	got, err = agentNamespaceListens(env, 4242, "127.0.0.1", port)
	if err != nil || !got {
		t.Fatalf("IPv4 wildcard = %v, %v; want true, nil", got, err)
	}
}
