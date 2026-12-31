// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"fmt"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/escrow"
)

// ReadEscrowKeys parses the optional inline key and keys held in offline files.
// Use files to keep private material out of shell history and process arguments.
func ReadEscrowKeys(inline string, files []string) (escrow.Keys, error) {
	var texts []string
	if inline != "" {
		texts = append(texts, inline)
	}
	if len(texts)+len(files) > 2 {
		return escrow.Keys{}, fmt.Errorf("supply at most one legacy and one hybrid escrow private key")
	}
	for _, path := range files {
		data, err := ReadVerifierFile(path)
		if err != nil {
			return escrow.Keys{}, fmt.Errorf("read escrow private key file: %w", err)
		}
		texts = append(texts, strings.TrimSpace(string(data)))
	}
	keys, err := escrow.ParseKeys(texts...)
	if err != nil {
		return escrow.Keys{}, fmt.Errorf("invalid escrow private key input: %w", err)
	}
	return keys, nil
}
