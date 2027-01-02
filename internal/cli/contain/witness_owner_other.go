// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package contain

func checkRetainedWitnessKeyOwner(_ *installEnv, _ string) error {
	return nil
}
