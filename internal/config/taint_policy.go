// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package config

// BalancedTaintPolicy reports whether the taint policy matrix applies the
// balanced profile. It mirrors session.PolicyMatrix: strict and permissive are
// explicit choices, and anything else, including an unnormalized empty value,
// evaluates as balanced.
func (c TaintConfig) BalancedTaintPolicy() bool {
	return c.Policy != ModeStrict && c.Policy != ModePermissive
}
