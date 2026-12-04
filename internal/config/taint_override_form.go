// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
)

// TaintFormMethodOverrideField is reserved for HTTP method tunneling.
const TaintFormMethodOverrideField = "_method"

var (
	formKeyNameMangler   = strings.NewReplacer(" ", "_", ".", "_")
	formKeySuffixMangler = strings.NewReplacer(" ", "_", ".", "_", "[", "_")
)

// TaintFormFieldAlias returns the name used to detect overlapping fields in
// lenient form parsers. Exact field matching still uses the original key.
func TaintFormFieldAlias(key string) string {
	key = strings.TrimLeft(key, " ")
	base, rest := key, ""
	if i := strings.IndexByte(key, '['); i >= 0 {
		base, rest = key[:i], key[i:]
		if strings.Contains(rest, "]") {
			rest = taintFormArrayPath(rest)
		} else {
			rest = "_" + formKeySuffixMangler.Replace(rest[1:])
		}
	}
	return jsonscan.FoldKey(formKeyNameMangler.Replace(base) + rest)
}

// PHP ignores text after a complete array path. An append index can select
// any position, so compare such a path at its parent.
func taintFormArrayPath(rest string) string {
	end := 0
	for end < len(rest) && rest[end] == '[' {
		closeIndex := strings.IndexByte(rest[end+1:], ']')
		if closeIndex < 0 {
			// An incomplete nested index can change how the root is stored.
			return ""
		}
		if closeIndex == 0 {
			break
		}
		end += closeIndex + 2
	}
	return rest[:end]
}

// TaintFormAliasesConflict reports whether either field can overwrite the
// other by naming the same field or its ancestor or descendant.
func TaintFormAliasesConflict(left, right string) bool {
	return left == right || strings.HasPrefix(left, right+"[") || strings.HasPrefix(right, left+"[")
}

func validateTaintOverrideFormNames(index int, fields map[string][]string) error {
	aliases := make(map[string]string, len(fields))
	methodAlias := TaintFormFieldAlias(TaintFormMethodOverrideField)
	for field := range fields {
		alias := TaintFormFieldAlias(field)
		if TaintFormAliasesConflict(alias, methodAlias) {
			return fmt.Errorf("taint.trust_overrides[%d].form_fields key %q is reserved for method overrides", index, field)
		}
		for previous, previousAlias := range aliases {
			if TaintFormAliasesConflict(alias, previousAlias) {
				return fmt.Errorf("taint.trust_overrides[%d].form_fields key %q aliases configured field %q", index, field, previous)
			}
		}
		aliases[field] = alias
	}
	return nil
}
