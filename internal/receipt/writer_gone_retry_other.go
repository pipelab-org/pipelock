// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !unix || aix

package receipt

func writerGoneForStart(dir string, c predecessorCandidate) (bool, error) {
	return candidateWriterGone(dir, c)
}
