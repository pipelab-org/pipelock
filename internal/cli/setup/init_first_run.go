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
)

const (
	initCAOrg      = "Pipelock"
	initCAValidity = 10 * 365 * 24 * time.Hour
)

// initCADir is created by init and used for nothing else.
const initCADir = "pipelock-ca"

// initCAPaths places the certificate authority beside the generated config, so
// this setup never shares or replaces a CA another Pipelock already uses.
func initCAPaths(configPath string) (certPath, keyPath string) {
	dir := filepath.Join(filepath.Dir(configPath), initCADir)
	return filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca-key.pem")
}

// createInitCA makes a new CA in a directory that must not exist yet. The
// config may sit in a project folder whose contents came from someone else, and
// adopting a CA found there would make the agent trust a key they hold. Nor is
// one replaced: the operator may still need it. Mkdir refuses files, symlinks
// and directories alike, so nothing already in place is read or followed.
func createInitCA(certPath, keyPath string) error {
	dir := filepath.Dir(certPath)
	if err := os.MkdirAll(filepath.Dir(dir), 0o750); err != nil {
		return fmt.Errorf("creating directory %s: %w", filepath.Dir(dir), err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%s already exists, and init does not reuse or replace a certificate authority; move it aside and run init again, or name its files under tls_interception in a config you write", dir)
		}
		return fmt.Errorf("creating directory %s: %w", dir, err)
	}
	ca, key, _, err := certgen.GenerateCA(initCAOrg, initCAValidity)
	if err == nil {
		err = certgen.SaveCA(certPath, keyPath, ca, key)
	}
	if err != nil {
		return errors.Join(fmt.Errorf("create certificate authority: %w", err), removeInitCA(certPath, keyPath))
	}
	return nil
}

// removeInitCA undoes createInitCA after a failed setup. It removes only the two
// files init writes and then the empty directory, never anything else in it.
func removeInitCA(certPath, keyPath string) error {
	var errs []error
	for _, path := range []string{certPath, keyPath, filepath.Dir(certPath)} {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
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
	p("  This describes the saved settings. Setup does not confirm that any program uses them.")
	p("  For web requests that go through this proxy:")
	p("    Web address    %s", address)
	p("    Data sent      %s", initScanPhrase(cfg, cfg.RequestBodyScanning.Enabled, cfg.RequestBodyScanning.Action))
	p("    Data received  %s", initScanPhrase(cfg, cfg.ResponseScanning.Enabled, cfg.ResponseScanning.Action))
	if exempt := len(cfg.TLSInterception.PassthroughDomains); cfg.TLSInterception.Enabled && exempt > 0 {
		p("    HTTPS sites    same checks as above for programs that accept Pipelock's certificate, except the %d configured passthrough entries", exempt)
	} else if cfg.TLSInterception.Enabled {
		p("    HTTPS sites    same checks as above for programs that accept Pipelock's certificate")
	} else {
		p("    HTTPS tunnels  ONLY THE SITE NAME is checked. Most sites use HTTPS, and what is sent to or")
		p("                   received from them is NOT checked.")
		if result.Setup != nil && result.Setup.Written {
			p("                   To check it too: %s", initInspectCommand(result))
		}
	}
	p("What is not protected:")
	p("  Traffic that goes around this proxy, including from programs that ignore proxy settings.")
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
	p("     If you cannot find a web request there, do not assume Pipelock checked it.")
	p("")
	p("Checks of the setup itself (these do not prove a real client is routed):")
	p("  pipelock check --config %s --url %s", pathArg, initCommandQuote(initCanaryURL(cfg), runtime.GOOS))
	p("  pipelock doctor --config %s", pathArg)
	p("  pipelock verify-install --config %s     # temporary-proxy synthetic checks", pathArg)
	p("")
}
