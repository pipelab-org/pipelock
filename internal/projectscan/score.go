// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package projectscan

// computeScore calculates a security score. A suggested config has no request
// limit, so none is credited and the most it can reach is 95.
// nil config means "unprotected" (no pipelock at all).
func computeScore(cfg *SuggestCfg) int {
	if cfg == nil {
		return 0
	}

	score := 0

	// DLP patterns cover found secrets (+20)
	score += 20

	// Env leak scanning enabled (+15)
	score += 15

	// Response scanning enabled (+15)
	score += 15

	// Domain blocklist active (+10)
	score += 10

	// SSRF protection active (+10)
	score += 10

	// Entropy analysis active (+10)
	score += 10

	// Git protection (+5)
	if cfg.GitEnabled {
		score += 5
	}

	// MCP servers wrapped (+10)
	// Only full credit if suggestion includes MCP guidance
	if cfg.Preset == AgentClaudeCode || cfg.Preset == AgentCursor {
		score += 10
	}

	return score
}
