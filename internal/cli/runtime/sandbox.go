// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
	"github.com/luckyPipewrench/pipelock/internal/sandbox"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// sandboxStderrIsTerminal is a seam so tests can verify interactive-only hints.
var sandboxStderrIsTerminal = cliutil.StderrIsTerminal

// SandboxCmd returns the sandbox cobra command.
func SandboxCmd() *cobra.Command {
	return sandboxCmd(sandbox.LaunchStandalone)
}

func sandboxCmd(launchStandalone func(sandbox.StandaloneLaunchConfig) error) *cobra.Command {
	var workspace string
	var configFile string
	var strict bool
	var bestEffort bool
	var bestEffortReason string
	var bestEffortExpiry string
	var dryRun bool
	var jsonOutput bool
	var envVars []string

	cmd := &cobra.Command{
		Use:   "sandbox [flags] -- COMMAND [ARGS...]",
		Short: "Run a command in an unprivileged sandbox (Linux only)",
		Long: `Runs a command with its own proxy on Linux. No running Pipelock service or
managed account is required. Landlock restricts file access. On linux/amd64,
seccomp also restricts system calls.

The private network blocks direct connections to the internet. Programs
must use the proxy for HTTP and HTTPS. Pipelock checks tunnel destinations.
Reading HTTPS content requires TLS interception and a client that trusts it.

Use --dry-run to check private network and loopback setup without starting
the command. If user namespaces are unavailable, --best-effort can authorize
proxy settings alone for networking. Programs can ignore those settings.
If setup fails after namespace creation, the command still won't start.

Examples:
  pipelock sandbox -- python agent.py
  pipelock sandbox --workspace /home/user/project -- node server.js
  pipelock sandbox --best-effort --best-effort-reason "container user namespaces disabled" --best-effort-expiry 30m -- python agent.py
  # Keep the config and its default audit log outside the workspace.
  pipelock sandbox --config ../pipelock.yaml -- bash -c "curl https://example.com"`,
		RunE: func(cmd *cobra.Command, args []string) error {
			dashIdx := cmd.ArgsLenAtDash()
			if dashIdx < 0 || dashIdx >= len(args) {
				return errors.New("usage: pipelock sandbox -- COMMAND [ARGS...]")
			}
			command := args[dashIdx:]

			// Load config for scanner.
			cfg, err := cliutil.LoadConfigOrDefault(configFile)
			if err != nil {
				return err
			}
			if err := cfg.ResolveRuntimeCredentials(); err != nil {
				return err
			}

			// Resolve workspace: CLI flag > config > cwd.
			if workspace == "" {
				workspace = cfg.Sandbox.Workspace
			}
			if workspace == "" {
				workspace, err = os.Getwd()
				if err != nil {
					return fmt.Errorf("resolving workspace: %w", err)
				}
			}
			workspace, _ = filepath.Abs(workspace)

			useStrict := strict || cfg.Sandbox.Strict
			if useStrict && (bestEffort || cfg.Sandbox.BestEffort) {
				return errors.New("--strict and --best-effort are mutually exclusive")
			}
			useBestEffort, useBestEffortReason, useBestEffortExpiry, err := resolveBestEffortOverride(
				bestEffort,
				bestEffortReason,
				bestEffortExpiry,
				cmd.Flags().Changed("best-effort-reason"),
				cmd.Flags().Changed("best-effort-expiry"),
				cfg.Sandbox.BestEffort,
				cfg.Sandbox.BestEffortReason,
				cfg.Sandbox.BestEffortExpiry,
			)
			if err != nil {
				return err
			}

			if useBestEffort {
				useBestEffortExpiry, err = anchorBestEffortExpiry(useBestEffortReason, useBestEffortExpiry)
				if err != nil {
					return err
				}
			}

			ctx, cancel := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer cancel()

			// Resolve --env flags: KEY=VALUE passes as-is, bare KEY inherits from parent.
			var extraEnv []string
			for _, e := range envVars {
				key, _, hasValue := strings.Cut(e, "=")
				if key == "" {
					return errors.New("--env requires a non-empty variable name")
				}
				if sandbox.IsDangerousEnvKey(key) {
					return fmt.Errorf("--env %s is blocked: this variable can subvert sandbox containment", key)
				}
				if hasValue {
					extraEnv = append(extraEnv, e)
				} else if val, found := os.LookupEnv(e); found {
					extraEnv = append(extraEnv, e+"="+val)
				}
			}

			// The launch configuration is assembled before the dry-run exit so a
			// preflight validates the same --env flags and override fields a real
			// launch would use; only the proxy handler is attached after the
			// proxy exists.
			launchCfg := sandbox.StandaloneLaunchConfig{
				Ctx:              ctx,
				Command:          command,
				Workspace:        workspace,
				Strict:           useStrict,
				BestEffort:       useBestEffort,
				BestEffortReason: useBestEffortReason,
				BestEffortExpiry: useBestEffortExpiry,
				ExtraEnv:         extraEnv,

				BridgeIdleTimeout: sandboxBridgeIdleTimeout(cfg),
			}

			// Merge custom filesystem policy from config into defaults.
			if cfg.Sandbox.FS != nil {
				p := sandbox.DefaultPolicy(workspace)
				p.AllowReadDirs = append(p.AllowReadDirs, cfg.Sandbox.FS.AllowRead...)
				p.AllowRWDirs = append(p.AllowRWDirs, cfg.Sandbox.FS.AllowWrite...)
				launchCfg.Policy = &p
			}

			auditFile := sandboxAuditFile(cfg)
			if auditFile != "" {
				policy := launchCfg.Policy
				if policy == nil {
					defaultPolicy := sandbox.DefaultPolicy(workspace)
					policy = &defaultPolicy
				}
				if err := policy.ValidatePrivateAuditPath(auditFile); err != nil {
					return err
				}
				launchCfg.AuditFile = auditFile
			}

			// Dry-run: preflight check without launching.
			if dryRun {
				result := launchCfg.Preflight()
				if jsonOutput {
					if err := printJSON(cmd.OutOrStdout(), result); err != nil {
						return err
					}
				} else {
					printPreflightText(cmd.OutOrStdout(), result)
				}
				switch result.Status {
				case sandbox.StatusReady:
					return nil
				case sandbox.StatusDegraded:
					return cliutil.ExitCodeError(1, fmt.Errorf("sandbox degraded"))
				default:
					return cliutil.ExitCodeError(2, fmt.Errorf("sandbox not available"))
				}
			}

			// Force forward proxy enabled -- sandbox bridge requires it.
			cfg.ForwardProxy.Enabled = true

			sc, err := scanner.New(cfg)
			if err != nil {
				return fmt.Errorf("create scanner: %w", err)
			}
			defer sc.Close()

			m := metrics.New()
			// Record decisions to the configured audit file, so a refusal's request
			// ID can be looked up with pipelock explain event. Only the file is
			// written: stdout and stderr are the sandboxed process's terminal, so
			// a "both" config does not echo audit lines there. Only a file sink
			// recording refusals can support a lookup.
			logger := audit.NewNop()
			if auditFile != "" {
				fileLogger, logErr := audit.NewDurableFile(cfg.Logging.Format, auditFile, cfg.Logging.IncludeAllowed, cfg.Logging.IncludeBlocked)
				if logErr != nil {
					return fmt.Errorf("create sandbox audit logger: %w", logErr)
				}
				if err := fileLogger.RequireSingleFileLink(); err != nil {
					fileLogger.Close()
					return err
				}
				logger = fileLogger
			}
			defer logger.Close()
			if auditFile != "" {
				wirePromptInjectionAudit(sc, logger)
				announcePromptInjectionPolicy(cfg, logger, cmd.ErrOrStderr())
			} else {
				// No structured audit sink: disclose the policy and report
				// warn-only wording observations on stderr instead.
				announcePromptInjectionPolicy(cfg, nil, cmd.ErrOrStderr())
				wirePromptInjectionStderr(sc, cmd.ErrOrStderr())
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(),
					"pipelock: no audit file configured (set logging.output to file or both with logging.file); refusals are not recorded, so they carry no explain event lookup")
			}
			if auditFile != "" && !logger.RecordsBlocked() {
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(),
					"pipelock: logging.include_blocked is off; refusals carry no explain event lookup")
			}

			// Build the proxy once, share across connections.
			p, pErr := proxy.New(cfg, logger, sc, m, proxy.WithEventLookupHints(logger.RecordsBlockedJSON()))
			if pErr != nil {
				return fmt.Errorf("proxy init: %w", pErr)
			}
			defer p.Close()
			if err := p.LoadCertCache(cfg); err != nil {
				return err
			}
			stopMetrics, metricsBoundAddr, metricsErr := startDedicatedMetricsServer(cmd.Context(), cfg.MetricsListen, m, cmd.ErrOrStderr())
			if metricsErr != nil {
				return metricsErr
			}
			defer stopMetrics()
			p.UpdateMetricsDialTargetFromBoundAddr(metricsBoundAddr)
			handler := p.Handler()

			_, _ = fmt.Fprintf(cmd.ErrOrStderr(),
				"pipelock: launching sandboxed process %v (workspace=%s, mode=%s)\n",
				command, workspace, cfg.Mode)
			if auditFile != "" && logger.RecordsBlocked() && sandboxStderrIsTerminal != nil && sandboxStderrIsTerminal() {
				lookupCmd := "pipelock explain event --blocked --last --log " + cliutil.QuoteCommandArg(auditFile, runtime.GOOS)
				if configFile != "" && configFile != "-" {
					lookupCmd = "pipelock explain event --blocked --last --config " + cliutil.QuoteCommandArg(configFile, runtime.GOOS)
				}
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(),
					"pipelock: if a request fails with \"403 Forbidden\", Pipelock may have stopped it. To see why:\n  %s\n"+
						"pipelock: OS or sandbox denials (permission errors or blocked direct connections) come from Landlock/seccomp/netns, not the proxy, and are not in the proxy audit log.\n",
					lookupCmd)
			}

			// ProxyHandler: each connection from the sandboxed agent goes
			// through pipelock's full scanner pipeline via an HTTP server
			// that handles both CONNECT tunnels and plain HTTP forwarding.
			proxyHandler := func(ctx context.Context, conn net.Conn) {
				serveSingleProxyConn(ctx, conn, handler)
			}

			launchCfg.ProxyHandler = proxyHandler
			if useBestEffort {
				reportBestEffortAdmission(cmd.ErrOrStderr())
			}

			return launchStandalone(launchCfg)
		},
	}

	cmd.Flags().StringVar(&workspace, "workspace", "", "sandbox workspace directory (default: current directory)")
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "config file path")
	cmd.Flags().BoolVar(&strict, "strict", false, "strict mode: error if any containment layer is unavailable, mount private /dev/shm, block clone3")
	cmd.Flags().BoolVar(&bestEffort, "best-effort", false, "allow advisory proxy settings if user namespaces are unavailable (requires reason and expiry)")
	cmd.Flags().StringVar(&bestEffortReason, "best-effort-reason", "", "reason for a command-line best-effort override (must be supplied with --best-effort)")
	cmd.Flags().StringVar(&bestEffortExpiry, "best-effort-expiry", "", "admission-time duration or RFC3339 expiry for a command-line best-effort override; does not stop a running child; later launches require re-authorization")
	cmd.Flags().StringArrayVar(&envVars, "env", nil, "pass environment variable to sandboxed process (KEY or KEY=VALUE, repeatable)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "check sandbox capabilities without launching (exit 0=capabilities ok, 1=degraded, 2=error)")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "output dry-run result as JSON")
	return cmd
}

// sandboxAuditFile returns the audit file the sandbox should record to, or ""
// when the config has no file sink. It applies the rule pipelock explain event
// uses to find the log, so a request ID the sandbox hands out resolves there.
func sandboxAuditFile(cfg *config.Config) string {
	if cfg.Logging.File != "" && (cfg.Logging.Output == config.OutputFile || cfg.Logging.Output == config.OutputBoth) {
		return filepath.Clean(cfg.Logging.File)
	}
	return ""
}

// singleConnListener wraps a net.Conn as a net.Listener that returns
// that connection once and then blocks until Close is called.
// Blocking after the first Accept keeps http.Server.Serve alive while
// the connection goroutine runs, rather than returning immediately.
type singleConnListener struct {
	ch        chan net.Conn
	addr      net.Addr
	closeOnce sync.Once
}

func newSingleConnListener(conn net.Conn) *singleConnListener {
	ln := &singleConnListener{
		ch:   make(chan net.Conn, 1),
		addr: conn.LocalAddr(),
	}
	ln.ch <- conn
	return ln
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	conn, ok := <-l.ch
	if !ok {
		return nil, net.ErrClosed
	}
	return conn, nil
}

func (l *singleConnListener) Close() error {
	l.closeOnce.Do(func() { close(l.ch) })
	return nil
}

func (l *singleConnListener) Addr() net.Addr { return l.addr }

// serveSingleProxyConn serves one accepted bridge connection through an
// http.Server and waits until both the connection lifecycle and any active
// HTTP/CONNECT handler (including hijacked tunnels) have returned. When ctx
// ends, requests are canceled and tunnels release their upstream side.
func serveSingleProxyConn(ctx context.Context, conn net.Conn, handler http.Handler) {
	ctx = proxy.WithTunnelShutdown(ctx)
	ln := newSingleConnListener(conn)
	var activeHandlers sync.WaitGroup
	var connDoneOnce sync.Once
	connDone := make(chan struct{})
	finishConn := func() {
		connDoneOnce.Do(func() {
			_ = ln.Close()
			close(connDone)
		})
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			activeHandlers.Add(1)
			defer activeHandlers.Done()
			handler.ServeHTTP(w, r)
		}),
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 30 * time.Second, // prevent slowloris
		IdleTimeout:       30 * time.Second, // don't hold idle connections
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
				finishConn()
			}
		},
	}
	_ = srv.Serve(ln)
	<-connDone
	activeHandlers.Wait()
}

const stateUnavailable = "unavailable"

// printPreflightText writes a human-readable preflight result.
func printPreflightText(w io.Writer, r sandbox.PreflightResult) {
	status := strings.ToUpper(r.Status)
	active := 0
	for _, l := range r.Layers {
		if l.Available {
			active++
		}
	}
	_, _ = fmt.Fprintf(w, "Sandbox Preflight: %s (%d/%d layers available)\n\n", status, active, len(r.Layers))

	if r.Workspace != "" {
		_, _ = fmt.Fprintf(w, "  Workspace:    %s\n", r.Workspace)
	}
	if len(r.Command) > 0 {
		_, _ = fmt.Fprintf(w, "  Command:      %s\n", strings.Join(r.Command, " "))
	}
	if r.Mode == "strict" {
		_, _ = fmt.Fprintln(w, "  Mode:         strict")
	}

	_, _ = fmt.Fprintln(w, "\n  Layers:")
	for _, l := range r.Layers {
		requirement := "optional"
		if l.Required {
			requirement = "required"
		} else if l.Name == sandbox.LayerNetNS {
			requirement = "best-effort"
		}
		state := "available"
		if !l.Available {
			state = stateUnavailable
		}
		detail := ""
		if l.Detail != "" {
			detail = " (" + l.Detail + ")"
		}
		reason := ""
		if l.Reason != "" {
			reason = " — " + l.Reason
		}
		_, _ = fmt.Fprintf(w, "    %s [%s]: %s%s%s\n", l.Name, requirement, state, detail, reason)
		if l.Name == sandbox.LayerNetNS && !l.Required {
			_, _ = fmt.Fprintln(w, "      If user namespaces are unavailable, proxy settings alone apply. Programs can ignore them.")
		}
	}

	for _, e := range r.Errors {
		_, _ = fmt.Fprintf(w, "\n  ERROR: %s\n", e)
	}
	for _, w2 := range r.Warnings {
		_, _ = fmt.Fprintf(w, "\n  WARNING: %s\n", w2)
	}
}

// printJSON writes a value as indented JSON.
func printJSON(w io.Writer, v interface{}) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// sandboxBridgeIdleTimeout is the idle bound for the sandbox-side bridge
// relay. The bridge carries CONNECT tunnels, WebSocket traffic, and plain
// HTTP requests whose response the parent may wait fetch_proxy.timeout_seconds
// for, so it takes the largest of those parent timers: the parent proxy
// remains the policy authority, and the bridge only reaps relays the parent
// has already let go.
func sandboxBridgeIdleTimeout(cfg *config.Config) time.Duration {
	secs := max(cfg.ForwardProxy.IdleTimeoutSeconds, cfg.WebSocketProxy.IdleTimeoutSeconds, cfg.FetchProxy.TimeoutSeconds)
	if secs <= 0 {
		return 0
	}
	// Saturate rather than let the multiplication wrap to a negative or short
	// duration. Validation already bounds these fields far below this.
	if int64(secs) > int64(sandbox.MaxBridgeIdleTimeout/time.Second) {
		return sandbox.MaxBridgeIdleTimeout
	}
	return time.Duration(secs) * time.Second
}
