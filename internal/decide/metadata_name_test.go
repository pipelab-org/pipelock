// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package decide

import (
	"context"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// The hooks don't look names up, so a published metadata name has to be refused
// by name, the same way each surface refuses the address.
func TestDecide_MetadataNameRefused(t *testing.T) {
	const target = "http://metadata.google.internal/computeMetadata/v1/"
	for name, action := range map[string]Action{
		"shell":                      {Source: "test", Kind: EventShellExecution, Shell: &ShellPayload{Command: "curl -H 'Metadata-Flavor: Google' " + target}},
		"shell arg":                  {Source: "test", Kind: EventShellExecution, Shell: &ShellPayload{Command: "curl metadata.google.internal/computeMetadata/v1/"}},
		"shell root dot":             {Source: "test", Kind: EventShellExecution, Shell: &ShellPayload{Command: "curl http://Metadata.Google.Internal./"}},
		"shell fullwidth":            {Source: "test", Kind: EventShellExecution, Shell: &ShellPayload{Command: "curl http://metadata\u3002google\u3002internal/"}},
		"shell arg, query":           {Source: "test", Kind: EventShellExecution, Shell: &ShellPayload{Command: "curl metadata.google.internal?x=1"}},
		"shell arg, fragment":        {Source: "test", Kind: EventShellExecution, Shell: &ShellPayload{Command: "curl 'metadata.google.internal#x'"}},
		"shell unsplittable":         {Source: "test", Kind: EventShellExecution, Shell: &ShellPayload{Command: "curl metadata.google.internal/x # it's"}},
		"shell unknown option":       {Source: "test", Kind: EventShellExecution, Shell: &ShellPayload{Command: "curl --not-a-real-option metadata.google.internal/x"}},
		"shell bare unicode":         {Source: "test", Kind: EventShellExecution, Shell: &ShellPayload{Command: "curl metadata\u3002google\u3002internal/computeMetadata/v1/"}},
		"shell bare fullwidth":       {Source: "test", Kind: EventShellExecution, Shell: &ShellPayload{Command: "curl \uff4detadata.google.internal/computeMetadata/v1/"}},
		"shell unknown unicode":      {Source: "test", Kind: EventShellExecution, Shell: &ShellPayload{Command: "curl --not-a-real-option metadata\u3002google\u3002internal/x"}},
		"shell unsplittable unicode": {Source: "test", Kind: EventShellExecution, Shell: &ShellPayload{Command: "curl metadata\u3002google\u3002internal/x # it's"}},
		"webfetch":                   {Source: "test", Kind: EventWebFetch, WebFetch: &WebFetchPayload{URL: target}},
	} {
		for mode, enforce := range map[string]bool{"enforce": true, "audit": false} {
			t.Run(name+" "+mode, func(t *testing.T) {
				cfg, sc := shellDestinationScanner(t, nil)
				cfg.Enforce = &enforce
				d := Decide(context.Background(), cfg, sc, nil, action)
				if name == "webfetch" && !enforce {
					// Audit mode releases a WebFetch to the address too.
					if d.Outcome != Allow || d.UserMessage == "" {
						t.Errorf("outcome=%v message=%q, want a warning", d.Outcome, d.UserMessage)
					}
					return
				}
				if d.Outcome != Deny || len(d.Evidence) == 0 || d.Evidence[0].Scanner != scanner.ScannerSSRFMetadata {
					t.Errorf("outcome=%v evidence=%+v", d.Outcome, d.Evidence)
				}
			})
		}
	}
	cfg, sc := shellDestinationScanner(t, nil)
	d := Decide(context.Background(), cfg, sc, nil, Action{
		Source: "test", Kind: EventShellExecution,
		Shell: &ShellPayload{Command: "curl https://metadata.google.internal.vendor.example/"},
	})
	if d.Outcome != Allow {
		t.Errorf("refused a name that only starts like the metadata host: %s", d.UserMessage)
	}
	d = Decide(context.Background(), cfg, sc, nil, Action{
		Source: "test", Kind: EventShellExecution,
		Shell: &ShellPayload{Command: "curl metadata\u3002google\u3002internal.vendor.example/"},
	})
	if d.Outcome != Allow {
		t.Errorf("refused a unicode name that only starts like the metadata host: %s", d.UserMessage)
	}
}
