// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// RefuseEmptyMLDSAFlags rejects an ML-DSA key or pin flag given an empty value.
// A script with an unset variable must not end up running without the second
// signature it asked for. The root command calls it for every command.
func RefuseEmptyMLDSAFlags(cmd *cobra.Command) error {
	var err error
	cmd.Flags().Visit(func(flag *pflag.Flag) {
		if err != nil || !strings.Contains(flag.Name, "mldsa") {
			return
		}
		values := []string{flag.Value.String()}
		if list, ok := flag.Value.(pflag.SliceValue); ok {
			values = list.GetSlice()
		}
		for _, value := range values {
			if strings.TrimSpace(value) == "" {
				err = fmt.Errorf("--%s was given without a value", flag.Name)
			}
		}
	})
	return err
}
