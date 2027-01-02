// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/ael"
	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract/proxydecision"
	"github.com/luckyPipewrench/pipelock/internal/destination"
	"github.com/luckyPipewrench/pipelock/internal/digestorigin"
	guardfs "github.com/luckyPipewrench/pipelock/internal/guard"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/posturebinding"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/sandbox"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/signing"
	"github.com/luckyPipewrench/pipelock/internal/verification"
)

// GuardLaunchOptions is the fully resolved operator request.
type GuardLaunchOptions struct {
	Context   context.Context
	Config    *config.Config
	Profile   string
	Workspace string
	Command   []string
	Stderr    io.Writer

	nativeAELCapacityLimit int64
}

// GuardPreflight validates the runtime contract and probes every required
// phase-0 capability without launching the command.
func GuardPreflight(cfg *config.Config, profile, workspace string, command []string) (sandbox.PreflightResult, error) {
	if err := validateGuardRuntime(cfg); err != nil {
		return sandbox.PreflightResult{}, err
	}
	resolved, err := filepath.Abs(workspace)
	if err != nil {
		return sandbox.PreflightResult{}, fmt.Errorf("resolving guard workspace: %w", err)
	}
	if err := validateGuardRuntimeObjects(cfg, profile); err != nil {
		return sandbox.PreflightResult{}, err
	}
	requirements := sandbox.PreflightRequirements{
		RequireNetNS:        true,
		RequireProxyHandler: true,
		RequireLandlock:     true,
		MinimumLandlockABI:  guardfs.MinimumABI,
	}
	// Report the platform refusal in the usual preflight format before
	// attempting Linux executable lookup on a native Windows path.
	if runtime.GOOS != "linux" {
		return sandbox.PreflightWithRequirements(resolved, command, nil, requirements), nil
	}
	executable, err := resolveGuardExecutable(command, resolved)
	if err != nil {
		return sandbox.PreflightResult{}, err
	}
	if err := guardfs.ValidateExecutionPaths(resolved, resolved, executable); err != nil {
		return sandbox.PreflightResult{}, err
	}
	policy, err := guardSandboxPolicy(cfg, profile, resolved)
	if err != nil {
		return sandbox.PreflightResult{}, err
	}
	policy.AllowRWDirs = existingGuardPreflightDirs(policy.AllowRWDirs)
	result := sandbox.PreflightWithRequirements(resolved, command, &policy, requirements)
	// The workspace is always writable. A missing erratum fix withholds
	// cross-directory rename/link without making an otherwise ready launch fail.
	if guardReferErratumMissing() {
		result.Warnings = append(result.Warnings, guardfs.ReferWithheldReason)
	}
	return result, nil
}

// guardReferErratumMissing is a variable so tests can simulate an unpatched kernel.
var guardReferErratumMissing = guardfs.ReferErratumMissing

// LaunchGuard runs an operator command under the Linux HTTP/HTTPS preview.
func LaunchGuard(opts GuardLaunchOptions) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("%w: guard requires Linux", sandbox.ErrUnavailable)
	}
	return launchGuard(opts, sandbox.LaunchStandalone)
}

func launchGuard(opts GuardLaunchOptions, launchStandalone func(sandbox.StandaloneLaunchConfig) error) error {
	if opts.Config == nil {
		return errors.New("guard config is nil")
	}
	if len(opts.Command) == 0 {
		return errors.New("guard command is empty")
	}
	if opts.Stderr == nil {
		opts.Stderr = io.Discard
	}
	opts.Stderr = &stderrSyncWriter{w: opts.Stderr}
	opts.Config = opts.Config.Clone()
	if err := opts.Config.ResolveRuntimeCredentials(); err != nil {
		return err
	}
	if err := validateGuardRuntime(opts.Config); err != nil {
		return err
	}
	workspace, err := filepath.Abs(opts.Workspace)
	if err != nil {
		return fmt.Errorf("resolving guard workspace: %w", err)
	}
	if err := sandbox.ValidateWorkspace(workspace); err != nil {
		return fmt.Errorf("guard workspace: %w", err)
	}
	if err := validateGuardRuntimeObjects(opts.Config, opts.Profile); err != nil {
		return err
	}
	executable, err := resolveGuardExecutable(opts.Command, workspace)
	if err != nil {
		return err
	}
	prepared, err := guardfs.PrepareExecution(opts.Config, opts.Profile, workspace, workspace, executable, os.Getuid())
	if err != nil {
		return fmt.Errorf("prepare Guard manifest before sandbox launch: %w", err)
	}
	if !prepared.Complete() {
		outcomes := prepared.Outcomes()
		_ = prepared.Close()
		return fmt.Errorf("prepare Guard manifest before sandbox launch: incomplete grants: %+v", outcomes)
	}
	if err := prepared.Close(); err != nil {
		return fmt.Errorf("close prepared Guard manifest: %w", err)
	}

	runtimeCfg := opts.Config.Clone()
	// Guard authorizes only its service declarations, independently of grants
	// configured for the ordinary proxy.
	runtimeCfg.DestinationGrants = nil
	runtimeCfg.ForwardProxy.Enabled = true
	grants, err := guardDestinationGrants(runtimeCfg.Guard.Services)
	if err != nil {
		return err
	}
	sc, err := scanner.NewWithOptions(runtimeCfg, scanner.Options{DestinationGrants: grants})
	if err != nil {
		return fmt.Errorf("create guard scanner: %w", err)
	}
	defer sc.Close()

	logger, err := audit.NewWithStream(
		runtimeCfg.Logging.Format,
		runtimeCfg.Logging.Output,
		runtimeCfg.Logging.File,
		runtimeCfg.Logging.IncludeAllowed,
		runtimeCfg.Logging.IncludeBlocked,
		opts.Stderr,
	)
	if err != nil {
		return fmt.Errorf("create guard audit logger: %w", err)
	}
	defer logger.Close()
	wirePromptInjectionAudit(sc, logger)
	announcePromptInjectionPolicy(runtimeCfg, logger, opts.Stderr)

	guardMetrics := metrics.New()
	baseCtx := ctxOrBackground(opts.Context)
	evidence, err := newGuardEvidence(baseCtx, runtimeCfg, sc, guardMetrics, opts.Stderr, ael.NewCapacity(opts.nativeAELCapacityLimit))
	if err != nil {
		return err
	}
	defer evidence.close()
	ctx, cancel := signal.NotifyContext(baseCtx, syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	evidence.onRequiredFailure = func(err error) {
		if !evidence.require || err == nil {
			return
		}
		evidence.requiredFailure.CompareAndSwap(nil, &err)
		cancel()
	}
	capacity := evidence.emitter.NativeCapacity()
	var capacityWG sync.WaitGroup
	watchNativeCapacity(ctx, &capacityWG, capacity, cancel, opts.Stderr)
	defer func() {
		cancel()
		capacityWG.Wait()
	}()
	guardReady := make(chan struct{})
	var guardReadyOnce sync.Once

	p, err := proxy.New(runtimeCfg, logger, sc, guardMetrics, evidence.proxyOptions...)
	if err != nil {
		return fmt.Errorf("create guard proxy: %w", err)
	}
	defer p.Close()
	if err := p.LoadCertCache(runtimeCfg); err != nil {
		return err
	}
	handler := p.Handler()
	proxyHandler := func(connCtx context.Context, conn net.Conn) {
		select {
		case <-guardReady:
		case <-ctx.Done():
			_ = conn.Close()
			return
		case <-connCtx.Done():
			_ = conn.Close()
			return
		}
		serveSingleProxyConn(connCtx, conn, handler)
	}

	policy, err := guardSandboxPolicy(runtimeCfg, opts.Profile, workspace)
	if err != nil {
		return err
	}
	declaration := runtimeCfg.Guard
	configPolicyHash := runtimeCfg.CanonicalPolicyHash()
	launchErr := launchStandalone(sandbox.StandaloneLaunchConfig{
		Ctx:                     ctx,
		Command:                 opts.Command,
		Workspace:               workspace,
		Policy:                  &policy,
		RequireNetNS:            true,
		BridgeIdleTimeout:       sandboxBridgeIdleTimeout(runtimeCfg),
		DeveloperEnvironment:    os.Environ(),
		UseDeveloperEnvironment: true,
		ProxyHandler:            proxyHandler,
		RequireProxyHandler:     true,
		GuardDeclaration:        &declaration,
		GuardProfile:            opts.Profile,
		GuardPolicyHash:         configPolicyHash,
		GuardAppliedPreExec: func(tempDir string, encoded []byte) error {
			var proof guardfs.ExecutionProof
			if err := json.Unmarshal(encoded, &proof); err != nil {
				return fmt.Errorf("decoding child enforcement proof: %w", err)
			}
			if err := proof.VerifyInvocation(guardfs.ExecControlOptions{
				Profile: opts.Profile, PolicyHash: configPolicyHash,
				Workspace: workspace, TempDir: tempDir, Binary: executable,
			}, opts.Command); err != nil {
				return err
			}
			if err := evidence.activate(proof); err != nil {
				return err
			}
			guardReadyOnce.Do(func() { close(guardReady) })
			return nil
		},
	})
	// Shutdown seals are part of required evidence, so complete them before
	// deciding whether the child command succeeded.
	evidence.closeAfterDrain(launchErr)
	if failure := evidence.requiredFailure.Load(); failure != nil {
		return fmt.Errorf("flight_recorder.require_receipts is enabled but Guard receipt emission failed: %w", *failure)
	}
	select {
	case <-capacity.Stopped():
		return capacity.StopError()
	default:
		return launchErr
	}
}

func resolveGuardExecutable(command []string, workspace string) (string, error) {
	if len(command) == 0 || command[0] == "" {
		return "", errors.New("guard command is empty")
	}
	resolved, err := sandbox.ResolveCommandInDir(command[0], os.Environ(), workspace)
	if err != nil {
		return "", fmt.Errorf("resolving guard command %q: %w", command[0], err)
	}
	return resolved, nil
}

type guardEvidence struct {
	proxyOptions      []proxy.Option
	recorder          *recorder.Recorder
	stop              func(error)
	emitter           *receipt.Emitter
	shards            *receipt.ReceiptShardSet
	ctx               context.Context
	heartbeat         time.Duration
	stderr            io.Writer
	require           bool
	onRequiredFailure func(error)
	requiredFailure   atomic.Pointer[error]
	activateOnce      sync.Once
	activateErr       error
	// requestOrigin holds the execution digest behind the run's guard-exec
	// request ID for the whole run, so it is never scanned as content.
	requestOrigin digestorigin.Digest
}

func (e *guardEvidence) close() {
	e.closeAfterDrain(nil)
}

func (e *guardEvidence) closeAfterDrain(drainErr error) {
	if e == nil {
		return
	}
	if e.stop != nil {
		e.stop(drainErr)
		e.stop = nil
	}
	if e.recorder != nil {
		_ = e.recorder.Close()
		e.recorder = nil
	}
}

func (e *guardEvidence) activate(proof guardfs.ExecutionProof) error {
	if e == nil || e.emitter == nil {
		return nil
	}
	e.activateOnce.Do(func() {
		e.activateErr = e.activateReceipts(proof)
	})
	return e.activateErr
}

func (e *guardEvidence) activateReceipts(proof guardfs.ExecutionProof) error {
	if e.require && e.onRequiredFailure == nil {
		return errors.New("required Guard receipt heartbeat has no failure cancellation callback")
	}
	// VerifyInvocation computed this digest moments ago; holding it here
	// keeps its origin past the grace period for a long run.
	e.requestOrigin, _ = digestorigin.Retain(proof.EffectivePolicyHash)
	var openErr error
	if e.shards != nil {
		openErr = e.shards.Activate(proof.ConfigPolicyHash)
	} else {
		// Every receipt carries this hash. Retained content that trips the
		// receipt detector refuses the run, required or not: it is a
		// configuration refusal, not an emission failure.
		if err := e.emitter.ValidateConfigHash(proof.ConfigPolicyHash); err != nil {
			return fmt.Errorf("guard receipts: %w", err)
		}
		e.emitter.UpdateConfigHash(proof.ConfigPolicyHash)
		openErr = emitStartupSessionOpen(e.emitter)
	}
	if errors.Is(openErr, receipt.ErrRetainedContent) {
		return fmt.Errorf("guard receipts: %w", openErr)
	}
	if err := openErr; err != nil {
		if e.require {
			return fmt.Errorf("emitting Guard session_open receipt: %w", err)
		}
		_, _ = fmt.Fprintf(e.stderr,
			"  Receipts: ERROR - Guard session_open could not be emitted: %v\n"+
				"            Receipt emission for this run is UNVERIFIED until resolved.\n", err)
	}
	if err := e.emitter.EmitDurable(receipt.EmitOpts{
		ActionID: receipt.NewActionID(), Verdict: config.ActionAllow,
		Layer: "guard", Pattern: "landlock_applied_pre_exec", Transport: "guard_exec",
		Method: "EXEC", Target: proof.Binary, PolicyHash: proof.ConfigPolicyHash,
		// RequestID is the signed per-action correlation field. Guard uses it to
		// carry the effective invocation digest without mislabeling that digest
		// as the canonical configuration policy hash.
		RequestID: "guard-exec:" + proof.EffectivePolicyHash,
	}); err != nil {
		if e.require {
			return fmt.Errorf("emitting Guard pre-exec enforcement receipt: %w", err)
		}
		_, _ = fmt.Fprintf(e.stderr, "  Receipts: ERROR - Guard pre-exec enforcement could not be emitted: %v\n", err)
	}
	var stop func(error)
	if e.shards != nil {
		stop = startStandaloneReceiptGroupLifecycle(e.ctx, e.heartbeat, e.shards, e.stderr, e.require, e.onRequiredFailure)
	} else {
		stop = startStandaloneReceiptLifecycle(e.ctx, e.heartbeat, e.emitter, e.stderr, e.require, e.onRequiredFailure)
	}
	e.stop = stop
	return nil
}

func newGuardEvidence(ctx context.Context, cfg *config.Config, sc *scanner.Scanner, m *metrics.Metrics, stderr io.Writer, nativeCapacity ...*ael.Capacity) (*guardEvidence, error) {
	if err := refuseUnwiredReceiptV3(cfg); err != nil {
		return nil, fmt.Errorf("creating Guard flight recorder: %w", err)
	}
	evidence := &guardEvidence{
		stop: func(error) {}, ctx: ctx, heartbeat: cfg.FlightRecorder.HeartbeatIntervalDuration(),
		stderr: stderr, require: cfg.FlightRecorder.RequireReceipts,
	}
	if !cfg.FlightRecorder.Enabled || cfg.FlightRecorder.Dir == "" {
		if cfg.FlightRecorder.RequireReceipts {
			return nil, errors.New("flight_recorder.require_receipts is enabled but Guard has no configured recorder directory")
		}
		if cfg.FlightRecorder.Enabled {
			_, _ = fmt.Fprintln(stderr, "  Recorder: enabled but inert; set flight_recorder.dir and signing_key_path for signed Guard receipts")
		}
		return evidence, nil
	}

	recorderConfig := recorder.Config{
		Enabled:            true,
		Dir:                cfg.FlightRecorder.Dir,
		CheckpointInterval: cfg.FlightRecorder.CheckpointInterval,
		RetentionDays:      cfg.FlightRecorder.RetentionDays,
		Redact:             cfg.FlightRecorder.Redact,
		SignCheckpoints:    cfg.FlightRecorder.SignCheckpoints,
		WitnessKeyPath:     cfg.FlightRecorder.WitnessKeyPath,
		OnWitnessError: func(err error) {
			m.RecordEvidenceWitnessFailure(config.ReceiptFormatLegacy)
			_, _ = fmt.Fprintln(stderr, "automatic receipt witness failed:", err)
		},
		MaxEntriesPerFile: cfg.FlightRecorder.MaxEntriesPerFile,
		FileMode:          cfg.FlightRecorder.FileMode,
		RawEscrow:         cfg.FlightRecorder.RawEscrow,
		EscrowPublicKey:   cfg.FlightRecorder.EscrowPublicKey,
		Metrics:           m,
	}
	var privateKey ed25519.PrivateKey
	if cfg.FlightRecorder.SigningKeyPath != "" {
		key, err := signing.LoadPrivateKeyFile(cfg.FlightRecorder.SigningKeyPath)
		if err != nil {
			return nil, fmt.Errorf("loading Guard receipt signing key: %w", err)
		}
		privateKey = key
	}
	// The recorder owns this scanner generation as its receipt detector for
	// its whole lifetime (see recorder.NewWithScanner).
	rec, err := recorder.NewWithScanner(recorderConfig, sc, privateKey)
	if err != nil {
		return nil, fmt.Errorf("creating Guard flight recorder: %w", err)
	}
	evidence.recorder = rec
	var runSession string
	if cfg.FlightRecorder.ReceiptChainCount() == 1 {
		if len(privateKey) != 0 {
			if err := verifyPredecessorAEL(rec, verification.Options{Context: ctx}, stderr); err != nil {
				evidence.close()
				return nil, err
			}
		}
		runSession, err = acquireRunSession(rec)
		if err != nil {
			evidence.close()
			return nil, err
		}
	}
	evidence.proxyOptions = append(evidence.proxyOptions, proxy.WithRecorder(rec))
	if runSession != "" {
		evidence.proxyOptions = append(evidence.proxyOptions, proxy.WithSession(runSession))
	}

	postureResult, err := posturebinding.LoadRuntimeForReceipts(posturebinding.RuntimeReceiptOptions{
		ReceiptSigningEnabled:      cfg.FlightRecorder.SigningKeyPath != "",
		RequireContainmentEvidence: cfg.FlightRecorder.RequireContainmentEvidence,
		PinnedPostureSignerKey:     cfg.FlightRecorder.PostureSignerPublicKey,
		PinnedPostureMLDSAKey:      cfg.FlightRecorder.PostureSignerMLDSAKey,
		Stderr:                     stderr,
	})
	if err != nil {
		evidence.close()
		return nil, fmt.Errorf("loading Guard posture binding: %w", err)
	}
	var capacity *ael.Capacity
	if len(nativeCapacity) > 0 {
		capacity = nativeCapacity[0]
	}
	if cfg.FlightRecorder.ReceiptChainCount() > 1 {
		shards, groupOpts, groupErr := buildServerReceiptShardGroup(receipt.EmitterConfig{
			Recorder: rec, PrivKey: privateKey, ConfigHash: cfg.CanonicalPolicyHash(),
			Principal: "local", Actor: "pipelock", Metrics: m,
			PriorSignerKeys:     cfg.FlightRecorder.ReceiptGroupPriorSignerKeys,
			PostureBinding:      postureResult.Binding,
			PostureAvailability: string(postureResult.Availability),
			HeartbeatSeconds:    cfg.FlightRecorder.HeartbeatIntervalSecondsForReceipt(),
			NativeCapacity:      capacity,
		}, cfg.FlightRecorder.ReceiptChainCount(), cfg.FlightRecorder.SigningKeyPath, true)
		if groupErr != nil {
			evidence.close()
			return nil, fmt.Errorf("opening Guard receipt shard group: %w", withNativePredecessorRestartHint(groupErr))
		}
		evidence.shards = shards
		evidence.emitter = shards.ProcessEmitter()
		evidence.proxyOptions = append(evidence.proxyOptions, groupOpts...)
		_, _ = fmt.Fprintf(stderr, "  Recorder: %s (Guard receipt group armed; awaiting child enforcement proof)\n", cfg.FlightRecorder.Dir)
		return evidence, nil
	}
	emitter := receipt.NewEmitter(receipt.EmitterConfig{
		Recorder: rec, PrivKey: privateKey, ConfigHash: cfg.CanonicalPolicyHash(),
		Principal: "local", Actor: "pipelock", Metrics: m, PostureBinding: postureResult.Binding,
		PostureAvailability: string(postureResult.Availability),
		HeartbeatSeconds:    cfg.FlightRecorder.HeartbeatIntervalSecondsForReceipt(),
		NativeCapacity:      capacity,
		Session:             runSession,
	})
	if initErr := emitter.InitError(); errors.Is(initErr, receipt.ErrRetainedContent) {
		// A configuration refusal, not a missing emitter: refuse the run
		// whether or not receipts are required.
		evidence.close()
		return nil, fmt.Errorf("guard receipts: %w", initErr)
	}
	if !receiptEmitterReady(emitter) {
		if cfg.FlightRecorder.RequireReceipts {
			evidence.close()
			return nil, errors.New("flight_recorder.require_receipts is enabled but no healthy signed Guard receipt emitter is active")
		}
		_, _ = fmt.Fprintln(stderr, "  Receipts: disabled; set a healthy flight_recorder.signing_key_path to enable signed Guard receipts")
		return evidence, nil
	}
	evidence.emitter = emitter
	evidence.proxyOptions = append(evidence.proxyOptions,
		proxy.WithReceiptEmitter(emitter),
		proxy.WithReceiptKeyPath(cfg.FlightRecorder.SigningKeyPath),
	)
	if v2 := proxydecision.NewEmitter(proxydecision.EmitterConfig{
		Recorder: rec, Signer: proxydecision.NewKeyedSigner(privateKey),
		Sanitize:  proxydecision.SanitizeFromRedactor(rec.ReceiptRedactor()),
		Principal: "local", Actor: "pipelock", Session: runSession,
	}); v2 != nil {
		evidence.proxyOptions = append(evidence.proxyOptions, proxy.WithV2ReceiptEmitter(v2))
	}
	_, _ = fmt.Fprintf(stderr, "  Recorder: %s (Guard receipts armed; awaiting child enforcement proof)\n", cfg.FlightRecorder.Dir)
	return evidence, nil
}

func ctxOrBackground(ctx context.Context) context.Context {
	if ctx != nil {
		return ctx
	}
	return context.Background()
}

func validateGuardRuntime(cfg *config.Config) error {
	if cfg == nil {
		return errors.New("guard config is nil")
	}
	if cfg.Sandbox.BestEffort {
		return errors.New("guard refuses sandbox.best_effort:true; network namespace isolation is required")
	}
	if !cfg.EnforceEnabled() {
		return errors.New("guard refuses enforce:false; an egress guard cannot run audit-only")
	}
	if !cfg.DLP.ScanEnv {
		return errors.New("guard refuses dlp.scan_env:false because the preserved developer environment contains secret-bearing values")
	}
	return cfg.ValidateGuardDeclaration()
}

func guardDestinationGrants(services []config.GuardService) (destination.GrantSet, error) {
	grants := make([]destination.Grant, 0, len(services))
	for _, service := range services {
		grant, err := destination.NewGrant(destination.Network(service.Protocol), service.Host, service.Port)
		if err != nil {
			return destination.GrantSet{}, fmt.Errorf("guard service %q: %w", service.Name, err)
		}
		grants = append(grants, grant)
	}
	return destination.NewGrantSet(grants...)
}

func guardSandboxPolicy(cfg *config.Config, profileName, workspace string) (sandbox.Policy, error) {
	policy := sandbox.DefaultPolicy(workspace)
	if profileName == "" {
		if len(cfg.Guard.Profiles) != 0 {
			return sandbox.Policy{}, errors.New("guard profile is required when profiles are declared")
		}
		return policy, nil
	}
	var selected *config.GuardProfile
	for i := range cfg.Guard.Profiles {
		if cfg.Guard.Profiles[i].Name == profileName {
			selected = &cfg.Guard.Profiles[i]
			break
		}
	}
	if selected == nil {
		return sandbox.Policy{}, fmt.Errorf("guard profile %q not found", profileName)
	}
	byName := make(map[string]config.GuardManifest, len(cfg.Guard.Manifests))
	for _, manifest := range cfg.Guard.Manifests {
		byName[manifest.Name] = manifest
	}
	for _, name := range selected.Manifests {
		manifest := byName[name]
		policy.AllowReadFiles = append(policy.AllowReadFiles, manifest.ReadOnly...)
		policy.AllowReadDirs = append(policy.AllowReadDirs, manifest.ReadOnlyDirectories...)
		policy.AllowRWFiles = append(policy.AllowRWFiles, manifest.ReadWrite...)
		policy.AllowRWDirs = append(policy.AllowRWDirs, manifest.ReadWriteDirectories...)
	}
	return policy, nil
}

func validateGuardRuntimeObjects(cfg *config.Config, profileName string) error {
	selected := make(map[string]struct{})
	profileFound := false
	if profileName == "" {
		if len(cfg.Guard.Profiles) != 0 {
			return errors.New("guard profile is required when profiles are declared")
		}
		return nil
	}
	for _, profile := range cfg.Guard.Profiles {
		if profile.Name == profileName {
			profileFound = true
			for _, name := range profile.Manifests {
				selected[name] = struct{}{}
			}
			break
		}
	}
	if !profileFound {
		return fmt.Errorf("guard profile %q not found", profileName)
	}
	check := func(path string, wantDirectory, allowMissingLeaf bool) error {
		resolved, err := filepath.EvalSymlinks(path)
		if errors.Is(err, os.ErrNotExist) {
			if !allowMissingLeaf {
				return fmt.Errorf("guard path %q does not exist", path)
			}
			parent, parentErr := filepath.EvalSymlinks(filepath.Dir(filepath.Clean(path)))
			if parentErr != nil {
				return fmt.Errorf("guard writable directory parent for %q does not exist: %w", path, parentErr)
			}
			// EvalSymlinks proved this was a directory, but the path may be
			// replaced before the grant is prepared. Re-stat it so that race
			// fails closed instead of creating state beneath a non-directory.
			info, statErr := os.Stat(parent)
			if statErr != nil || !info.IsDir() {
				return fmt.Errorf("guard writable directory parent for %q is not a directory", path)
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("resolve Guard path %q: %w", path, err)
		}
		info, err := os.Stat(resolved)
		if err != nil {
			return fmt.Errorf("stat Guard path %q: %w", path, err)
		}
		if wantDirectory && !info.IsDir() {
			return fmt.Errorf("guard path %q is not a directory", path)
		}
		if !wantDirectory && !info.Mode().IsRegular() {
			return fmt.Errorf("guard path %q is not a regular file; sockets, FIFOs, and devices cannot be granted", path)
		}
		return nil
	}
	for _, manifest := range cfg.Guard.Manifests {
		if _, ok := selected[manifest.Name]; !ok {
			continue
		}
		for _, path := range append(append([]string{}, manifest.ReadOnly...), manifest.ReadWrite...) {
			if err := check(path, false, false); err != nil {
				return err
			}
		}
		for _, path := range manifest.ReadOnlyDirectories {
			if err := check(path, true, false); err != nil {
				return err
			}
		}
		for _, path := range manifest.ReadWriteDirectories {
			if err := check(path, true, true); err != nil {
				return err
			}
		}
	}
	return nil
}

func existingGuardPreflightDirs(paths []string) []string {
	existing := make([]string, 0, len(paths))
	for _, path := range paths {
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			existing = append(existing, path)
		}
	}
	return existing
}
