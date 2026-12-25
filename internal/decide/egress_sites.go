// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package decide

import ev "github.com/luckyPipewrench/pipelock/internal/egressevidence"

// HookEgressRegistry declares the agent-hook checks that classify outbound
// secrets before an agent acts. Hooks run in their own process and write no
// signed egress decisions, so a report must show them as out of scope. They
// stay out of the proxy registries: those hashes are signed into every run.
func HookEgressRegistry() (*ev.Registry, error) {
	site := func(location ev.Location, name string) ev.Site {
		return ev.Site{
			ID:    ev.SiteID("agent_hook.hook_decision." + string(location) + ".original." + name),
			Plane: ev.PlaneHook, Transport: ev.TransportHook, Location: location,
			View: ev.ViewOriginal, Boundary: ev.BoundaryHookDecision,
		}
	}
	return ev.NewRegistry([]ev.Site{
		site(ev.LocationEnvelope, "shell"),
		site(ev.LocationEnvelope, "file"),
		site(ev.LocationEnvelope, "json"),
		site(ev.LocationEnvelope, "hermes"),
		site(ev.LocationURL, "destination"),
	})
}
