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
	if form, present := fields["form_fields"]; present {
		if o.FormFields == nil {
			return fmt.Errorf("taint.trust_overrides: form_fields must be a nonempty mapping")
		}
		return validateTaintFormFieldYAML(&form)
	}
	return nil
}

func validateTaintFormFieldYAML(form *yaml.Node) error {
	// Typed decoding into []string drops nulls and coerces other scalars.
	// Check YAML's original value types before accepting the decoded map.
	var fields map[any][]yaml.Node
	if err := form.Decode(&fields); err != nil {
		return fmt.Errorf("taint.trust_overrides.form_fields: %w", err)
	}
	for rawKey, values := range fields {
		key, ok := rawKey.(string)
		if !ok {
			return fmt.Errorf("taint.trust_overrides.form_fields: keys must be strings")
		}
		for i := range values {
			if values[i].ShortTag() != "!!str" {
				return fmt.Errorf("taint.trust_overrides.form_fields[%q][%d] must be a string", key, i)
			}
		}
	}
	return nil
}
