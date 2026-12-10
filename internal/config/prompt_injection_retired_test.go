// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strings"
	"testing"
)

func TestLoadRejectsRetiredInjectionMaps(t *testing.T) {
	for _, key := range []string{"checkers", "surfaces"} {
		t.Run(key, func(t *testing.T) {
			yaml := "prompt_injection_detection: {" + key + ": {}}"
			for _, load := range []func([]byte) (*Config, error){LoadBytes, LoadPolicyBundleBytes} {
				_, err := load([]byte(yaml))
				if err == nil {
					t.Fatal("loaded a retired map")
				}
				for _, want := range []string{"prompt_injection_detection." + key, "prompt_injection_detection.enabled", "prompt_injection_detection.action"} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("error %q omits %q", err, want)
					}
				}
			}
		})
	}
}
