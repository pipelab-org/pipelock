// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/certgen"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/launchcontract"
)

const (
	initCAOrg      = "Pipelock"
	initCAValidity = 10 * 365 * 24 * time.Hour
)

// initCAPaths places the certificate authority beside the generated config, so
// this setup never shares or replaces a CA another Pipelock already uses.
func initCAPaths(configPath string) (certPath, keyPath string) {
	dir := filepath.Join(filepath.Dir(configPath), "tls")
	return filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca-key.pem")
}

// ensureInitCA creates the CA, or reuses a complete, loadable pair. A partial
// or unreadable pair is an error: replacing it would break clients that already
// trust the old certificate.
func ensureInitCA(certPath, keyPath string) error {
	_, certErr := os.Stat(certPath)
	_, keyErr := os.Stat(keyPath)
	if !errors.Is(certErr, fs.ErrNotExist) || !errors.Is(keyErr, fs.ErrNotExist) {
		if _, _, err := certgen.LoadCA(certPath, keyPath); err != nil {
			return fmt.Errorf("existing certificate authority in %s cannot be used; move that folder aside and run init again: %w", filepath.Dir(certPath), err)
		}
		data, err := os.ReadFile(filepath.Clean(certPath))
		if err == nil {
			err = launchcontract.ValidateCA(data, time.Now())
		}
		if err != nil {
			return fmt.Errorf("existing certificate authority %s cannot be used by pipelock exec; move its folder aside and run init again: %w", certPath, err)
		}
		return nil
	}
	ca, key, _, err := certgen.GenerateCA(initCAOrg, initCAValidity)
	if err != nil {
		return fmt.Errorf("generate certificate authority: %w", err)
	}
	return certgen.SaveCA(certPath, keyPath, ca, key)
}

// printInitCoverage states what the config checks and what it does not, from
// the config values the proxy will load. Nothing here claims a client is routed.
func printInitCoverage(w io.Writer, result *initResult, cfg *config.Config) {
	p := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format+"\n", a...) }
	address := "stopped if it contains a secret or points somewhere unsafe"
	if !cfg.EnforceEnabled() {
		address = "problems are recorded, but most are not stopped (enforce is off)"
	}
	p("What is protected:")
	p("  Nothing yet. Checks apply only to programs you start through Pipelock (steps below).")
	p("  For those programs:")
	p("    Web address    %s", address)
	p("    Data sent      %s", initScanPhrase(cfg, cfg.RequestBodyScanning.Enabled, cfg.RequestBodyScanning.Action))
	p("    Data received  %s", initScanPhrase(cfg, cfg.ResponseScanning.Enabled, cfg.ResponseScanning.Action))
	if exempt := len(cfg.TLSInterception.PassthroughDomains); cfg.TLSInterception.Enabled && exempt > 0 {
		p("    HTTPS sites    same checks as above, except %d site(s) this config exempts", exempt)
	} else if cfg.TLSInterception.Enabled {
		p("    HTTPS sites    same checks as above")
	} else {
		p("    HTTPS sites    ONLY THE SITE NAME is checked. Most sites use HTTPS, and what is sent to or")
		p("                   received from them is NOT checked.")
		if result.Setup != nil && result.Setup.Written {
			p("                   To check it too: %s", initInspectCommand(result))
		}
	}
	p("What is not protected:")
	p("  Programs you start any other way, and programs that ignore their proxy settings.")
	if result.Discover != nil && result.Discover.Unprotected > 0 {
		p("  %d MCP tool server(s) found on this computer. To see how to wrap them: pipelock discover --generate", result.Discover.Unprotected)
	}
	p("")
}

// initInspectCommand repeats this setup with HTTPS inspection. It replaces the
// config, so it is offered only right after init wrote it.
func initInspectCommand(result *initResult) string {
	command := "pipelock init --inspect-https --force"
	if result.Setup.Preset != "" && result.Setup.Preset != config.ModeBalanced {
		command += " --preset " + initCommandQuote(result.Setup.Preset, runtime.GOOS)
	}
	return command + " --output " + initCommandQuote(result.Setup.ConfigPath, runtime.GOOS)
}

func initScanPhrase(cfg *config.Config, enabled bool, action string) string {
	switch {
	case !enabled:
		return "not checked"
	case (action == config.ActionBlock || action == config.ActionAsk) && cfg.EnforceEnabled(): // ask has no approver and stops
		return "checked; problems are stopped"
	case action == config.ActionStrip:
		return "checked; problems are removed"
	default:
		return "checked; most problems are recorded but not stopped"
	}
}

func printInitNextSteps(w io.Writer, result *initResult, cfg *config.Config) {
	p := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format+"\n", a...) }
	configPath := result.Setup.ConfigPath
	pathArg := initCommandQuote(configPath, runtime.GOOS)
	// The lookup commands find this file on their own when it is in a standard
	// place. A PIPELOCK_CONFIG set in this window may not be set in the next.
	lookupArg := " --config " + pathArg
	if os.Getenv("PIPELOCK_CONFIG") == "" && cliutil.DiscoverConfigPath() == configPath {
		lookupArg = ""
	}

	p("Next steps:")
	if !result.Setup.Written && !result.Setup.SkippedExsting {
		p("  Dry run checked the proposed config only. Save it before running these commands.")
	}
	if runtime.GOOS == "windows" {
		p("  Commands below use PowerShell quoting.")
	}
	p("  1. Start Pipelock and leave it running (Ctrl+C stops it):")
	p("       pipelock run --config %s", pathArg)
	p("  2. In a second window, start your agent through it:")
	p("       pipelock exec --config %s -- YOUR-AGENT", pathArg)
	p("  3. See what your agent did and what was stopped, now or later:")
	p("       pipelock explain event%s", lookupArg)
	if cfg.Logging.IncludeAllowed {
		p("     If a web request is missing from that list, it did not go through this Pipelock.")
	}
	p("")
	p("Checks of the setup itself (these do not prove a real client is routed):")
	p("  pipelock check --config %s --url %s", pathArg, initCommandQuote(initCanaryURL(cfg), runtime.GOOS))
	p("  pipelock doctor --config %s", pathArg)
	p("  pipelock verify-install --config %s     # temporary-proxy synthetic checks", pathArg)
	p("")
}
