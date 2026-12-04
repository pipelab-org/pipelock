// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

// UnmarshalYAML preserves strict field checking and distinguishes an explicitly
// null body predicate from an omitted predicate.
func (o *TaintTrustOverride) UnmarshalYAML(decode func(any) error) error {
	type override TaintTrustOverride
	if err := decode((*override)(o)); err != nil {
		return err
	}
	var fields map[string]yaml.Node
	if err := decode(&fields); err != nil {
		return err
	}
	if _, present := fields["graphql"]; present && o.GraphQL == nil {
		return fmt.Errorf("taint.trust_overrides: graphql must be a mapping")
	}
	if _, present := fields["json_fields"]; present && o.JSONFields == nil {
		return fmt.Errorf("taint.trust_overrides: json_fields must be a nonempty mapping")
	}
	if _, present := fields["form_fields"]; present && o.FormFields == nil {
		return fmt.Errorf("taint.trust_overrides: form_fields must be a nonempty mapping")
	}
	return nil
}
