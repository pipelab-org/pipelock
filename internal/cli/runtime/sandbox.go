// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
	"github.com/luckyPipewrench/pipelock/internal/sandbox"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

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
		Long: `Runs a command with up to three layers of unprivileged containment:

  - Landlock: restricts filesystem access (read, write, exec)
  - seccomp (linux/amd64): blocks dangerous syscalls (ptrace, mount, io_uring)
  - Network namespace: isolates network (traffic routed through pipelock scanner)

Agent HTTP/HTTPS traffic is routed through pipelock's full scanner pipeline
(DLP, SSRF, blocklist, rate limiting, entropy analysis) via a bridge proxy.

Use --best-effort inside containers where user namespace creation is blocked
(e.g. Kubernetes with default seccomp). Landlock remains mandatory. On
linux/amd64, seccomp is also applied. Network scanning uses proxy-based routing
instead of kernel-enforced isolation and may be bypassed by direct egress.

Examples:
  pipelock sandbox -- python agent.py
  pipelock sandbox --workspace /home/user/project -- node server.js
  pipelock sandbox --best-effort --best-effort-reason "container user namespaces disabled" --best-effort-expiry 30m -- python agent.py
  pipelock sandbox --config pipelock.yaml -- bash -c "curl https://example.com"`,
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

			// Dry-run: preflight check without launching.
			if dryRun {
				result := sandbox.Preflight(workspace, command, launchCfg.Policy, useStrict)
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
			// a "both" config does not echo audit lines there. Without a file sink
			// nothing is recorded, and the refusal must not offer a lookup.
			auditFile := sandboxAuditFile(cfg)
			logger := audit.NewNop()
			if auditFile != "" {
				fileLogger, logErr := audit.NewWithStream(cfg.Logging.Format, config.OutputFile, auditFile,
					cfg.Logging.IncludeAllowed, cfg.Logging.IncludeBlocked, io.Discard)
				if logErr != nil {
					return fmt.Errorf("create sandbox audit logger: %w", logErr)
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

			// Build the proxy once, share across connections.
			p, pErr := proxy.New(cfg, logger, sc, m)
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
			if auditFile == "" {
				handler = withoutLookupHint(handler)
			}

			_, _ = fmt.Fprintf(cmd.ErrOrStderr(),
				"pipelock: launching sandboxed process %v (workspace=%s, mode=%s)\n",
				command, workspace, cfg.Mode)

			// ProxyHandler: each connection from the sandboxed agent goes
			// through pipelock's full scanner pipeline via an HTTP server
			// that handles both CONNECT tunnels and plain HTTP forwarding.
			//
			// We use http.Server.Serve with a single-connection listener.
			// After the request is served (including CONNECT hijack/tunnel),
			// Serve returns because the next Accept returns ErrClosed.
			proxyHandler := func(conn net.Conn) {
				srv := &http.Server{
					Handler:           handler,
					ReadHeaderTimeout: 30 * time.Second, // prevent slowloris
					IdleTimeout:       30 * time.Second, // don't hold idle connections
				}
				_ = srv.Serve(&singleConnListener{conn: conn})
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
	cmd.Flags().BoolVar(&bestEffort, "best-effort", false, "degrade gracefully when namespace isolation is unavailable (e.g. inside containers)")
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

// withoutLookupHint drops the explain event command from every response. With
// no audit file the sandbox records nothing, so the command could never find
// the event it names. The request ID header stays; it is correct either way.
func withoutLookupHint(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(&lookupHintStripper{ResponseWriter: w}, r)
	})
}

// lookupHintStripper removes blockreason.HeaderOperator before headers go out.
// It forwards hijack and flush, which the CONNECT and streaming paths require.
type lookupHintStripper struct{ http.ResponseWriter }

func (w *lookupHintStripper) strip() { w.Header().Del(blockreason.HeaderOperator) }

func (w *lookupHintStripper) WriteHeader(status int) {
	w.strip()
	w.ResponseWriter.WriteHeader(status)
}

func (w *lookupHintStripper) Write(p []byte) (int, error) {
	w.strip()
	return w.ResponseWriter.Write(p)
}

func (w *lookupHintStripper) Flush() { _ = w.FlushError() }

func (w *lookupHintStripper) FlushError() error {
	w.strip()
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *lookupHintStripper) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.strip()
	return http.NewResponseController(w.ResponseWriter).Hijack()
}

func (w *lookupHintStripper) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// singleConnListener wraps a net.Conn as a net.Listener that returns
// exactly one connection then ErrClosed on subsequent calls.
type singleConnListener struct {
	conn net.Conn
	done bool
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	if l.done {
		return nil, net.ErrClosed
	}
	l.done = true
	return l.conn, nil
}

func (l *singleConnListener) Close() error   { return nil }
func (l *singleConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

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
	_, _ = fmt.Fprintf(w, "  Mode:         %s\n\n", r.Mode)

	_, _ = fmt.Fprintf(w, "  Layers:\n")
	for _, l := range r.Layers {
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
		_, _ = fmt.Fprintf(w, "    %s:  %s%s%s\n", l.Name, state, detail, reason)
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
