// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package sandbox

func auditReachLinks(string) error { return nil }
