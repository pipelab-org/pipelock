// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/atomicfile"
	"github.com/luckyPipewrench/pipelock/internal/certgen"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
)

const (
	initCAOrg      = "Pipelock"
	initCAValidity = 10 * 365 * 24 * time.Hour
)

// createInitCA makes a new CA in a new, uniquely named directory beside the
// config, and returns its file paths. The config may sit in a project folder
// whose contents came from someone else, so nothing already there is adopted:
// a CA found there could make the agent trust a key its author holds. Nothing
// is replaced or deleted either. A setup that fails later leaves an unused CA
// that no program trusts, and a retry makes its own.
func createInitCA(configPath string) (certPath, keyPath string, err error) {
	parent := filepath.Dir(configPath)
	if err := os.MkdirAll(parent, 0o750); err != nil {
		return "", "", fmt.Errorf("creating directory %s: %w", parent, err)
	}
	ca, key, _, err := certgen.GenerateCA(initCAOrg, initCAValidity)
	if err != nil {
		return "", "", fmt.Errorf("generate certificate authority: %w", err)
	}
	certPEM, keyPEM, err := certgen.EncodeCA(ca, key)
	if err != nil {
		return "", "", err
	}
	dir, err := os.MkdirTemp(parent, "pipelock-ca-")
	if err != nil {
		return "", "", fmt.Errorf("creating certificate authority directory: %w", err)
	}
	certPath, keyPath, err = writeInitCA(dir, certPEM, keyPEM)
	if err != nil {
		return "", "", fmt.Errorf("save certificate authority in %s: %w", dir, err)
	}
	return certPath, keyPath, nil
}

// writeInitCA preserves any existing files. If the key is created but writing
// the certificate fails, the new key stays in dir.
func writeInitCA(dir string, certPEM, keyPEM []byte) (certPath, keyPath string, err error) {
	certPath, keyPath = filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca-key.pem")
	if err := atomicfile.WriteNew(keyPath, keyPEM, 0o600); err != nil {
		return "", "", fmt.Errorf("write CA key: %w", err)
	}
	if err := atomicfile.WriteNew(certPath, certPEM, 0o600); err != nil {
		return "", "", fmt.Errorf("write CA cert: %w", err)
	}
	return certPath, keyPath, nil
}

// printInitCoverage states what the config checks and what it does not, from
// the config values the proxy will load. Nothing here claims a client is routed.
func printInitCoverage(w io.Writer, result *initResult, cfg *config.Config) {
	p := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format+"\n", a...) }
	address := "stopped if it contains a secret or points somewhere unsafe"
	if !cfg.EnforceEnabled() {
		address = "problems are recorded, but most are not stopped (enforce is off)"
	}
	if result.Setup != nil && result.Setup.Source == "proposed" {
		p("What the proposed settings would protect:")
		p("  These settings have not been saved or applied.")
	} else {
		p("What is protected:")
		p("  No program is covered until you start it through Pipelock (step 2 below).")
		p("  This describes the saved settings. Setup does not confirm that any program uses them.")
	}
	p("  For web requests that go through this proxy:")
	p("    Web address    %s", address)
	p("    Data sent      %s", initScanPhrase(cfg.RequestBodyScanning.Enabled, cfg.RequestBodyScanning.Action, cfg.EnforceEnabled()))
	p("    Data received  %s", initReceivedPhrase(cfg))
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

// initScanPhrase describes a scanner's action. blockApplies is false when the
// block action does not stop traffic: enforce gates it for request bodies, but
// response scanning applies its action whatever enforce says. An ask action has
// no approver and always stops.
func initScanPhrase(enabled bool, action string, blockApplies bool) string {
	switch {
	case !enabled:
		return "not checked"
	case action == config.ActionAsk || (action == config.ActionBlock && blockApplies):
		return "checked; problems are stopped"
	case action == config.ActionStrip:
		return "checked; problems are removed, or stopped if they can't be"
	default:
		return "checked; most problems are recorded but not stopped"
	}
}

// initReceivedPhrase describes what reads received web data. With no wording
// rule on, only the secret check on event streams reads its content. The
// built-in core rules run even with response scanning off, and a warn-only
// phrase policy caps whatever action response scanning sets. Init doesn't load
// rule bundles, so it can't say that none of them reads content.
func initReceivedPhrase(cfg *config.Config) string {
	rs := cfg.ResponseScanning
	bundles := ""
	if cfg.OperatorLanguageMode() != config.ActionAllow {
		bundles = ", unless an installed rule bundle adds a phrase rule"
	}
	coreOnly := !rs.Enabled && cfg.BuiltInLanguageMode() != config.ActionAllow
	warnOnly := cfg.PromptInjectionMode() == config.ActionWarn
	switch {
	case coreOnly && warnOnly:
		return "only the core phrase rules check it; matches are recorded but not stopped"
	case coreOnly && len(rs.CoreObserveExceptions) > 0:
		return "only the core phrase rules check it; matches are stopped, except those listed in core_observe_exceptions"
	case coreOnly:
		return "only the core phrase rules check it; matches are stopped"
	case rs.Enabled && warnOnly:
		return initScanPhrase(true, config.ActionWarn, true)
	case cfg.PromptInjectionMode() != config.ActionAllow:
		return initScanPhrase(rs.Enabled, rs.Action, true)
	case rs.Enabled && rs.SSEStreaming.Enabled:
		return "only event streams are checked, for secrets; other content is not" + bundles
	case rs.Enabled:
		return "content is not checked" + bundles
	default:
		return "not checked"
	}
}

func printInitNextSteps(w io.Writer, result *initResult, cfg *config.Config) {
	p := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format+"\n", a...) }
	configPath := result.Setup.ConfigPath
	pathArg := initCommandQuote(configPath, runtime.GOOS)
	// The lookup commands find this file on their own when it is in a standard
	// place. A PIPELOCK_CONFIG set in this window may not be set in the next.
	lookupArg := " --config " + pathArg
	if found, err := cliutil.DiscoverConfigPathStrict(); os.Getenv("PIPELOCK_CONFIG") == "" && err == nil && found == configPath {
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
