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

// TaintFormFieldAliases holds the paths lenient form parsers can store a key
// under: PHP's mangled name, Rack 2's bracket path, and qs's bracket-group path.
type TaintFormFieldAliases [3]string

// TaintFormFieldAlias returns the names used to detect overlapping fields in
// lenient form parsers. Exact field matching still uses the original key.
func TaintFormFieldAlias(key string) TaintFormFieldAliases {
	return TaintFormFieldAliases{
		taintFormPHPAlias(key),
		taintFormBracketAlias(key),
		taintFormQSAlias(key),
	}
}

func taintFormPHPAlias(key string) string {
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
		if closeIndex == 0 || rest[end+1:end+1+closeIndex] == " " {
			break
		}
		end += closeIndex + 2
	}
	return rest[:end]
}

// Rack 2 skips opening and closing brackets around each name segment, and qs
// reads a leading bracket group as the root name. An append index after the
// root can select any position, so compare such a path at its parent.
func taintFormBracketAlias(key string) string {
	var path strings.Builder
	for key != "" {
		if path.Len() > 0 && strings.HasPrefix(key, "[]") {
			break
		}
		if key[0] == '[' || key[0] == ']' {
			key = key[1:]
			continue
		}
		end := strings.IndexAny(key, "[]")
		if end < 0 {
			end = len(key)
		}
		if path.Len() == 0 {
			path.WriteString(key[:end])
		} else {
			path.WriteString("[" + key[:end] + "]")
		}
		key = key[end:]
	}
	return jsonscan.FoldKey(path.String())
}

// qs extracts a leading prefix (before the first "[") and then only bracketed
// "[...]" segments, ignoring text between "]" and the next "[".
func taintFormQSAlias(key string) string {
	var path strings.Builder
	if i := strings.IndexByte(key, '['); i < 0 {
		return jsonscan.FoldKey(key)
	} else if i > 0 {
		path.WriteString(key[:i])
		key = key[i:]
	}
	for {
		openIdx := strings.IndexByte(key, '[')
		if openIdx < 0 {
			break
		}
		rest := key[openIdx+1:]
		closeIdx := strings.IndexByte(rest, ']')
		if closeIdx < 0 {
			if lastOpen := strings.LastIndexByte(rest, '['); lastOpen >= 0 {
				rest = rest[lastOpen+1:]
			}
			if path.Len() == 0 {
				path.WriteString(rest)
			} else {
				path.WriteString("[" + rest + "]")
			}
			break
		}
		seg := rest[:closeIdx]
		if nestedOpen := strings.LastIndexByte(seg, '['); nestedOpen >= 0 {
			seg = seg[nestedOpen+1:]
		}
		if path.Len() == 0 {
			path.WriteString(seg)
		} else if seg == "" {
			break
		} else {
			path.WriteString("[" + seg + "]")
		}
		key = rest[closeIdx+1:]
	}
	return jsonscan.FoldKey(path.String())
}

// TaintFormAliasesConflict reports whether either field can overwrite the
// other in any modeled parser by naming the same field or its ancestor or
// descendant.
func TaintFormAliasesConflict(left, right TaintFormFieldAliases) bool {
	for i := range left {
		if left[i] == right[i] || strings.HasPrefix(left[i], right[i]+"[") || strings.HasPrefix(right[i], left[i]+"[") {
			return true
		}
	}
	return false
}

func validateTaintOverrideFormNames(index int, fields map[string][]string) error {
	aliases := make(map[string]TaintFormFieldAliases, len(fields))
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
