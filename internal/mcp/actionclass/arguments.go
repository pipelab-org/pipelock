// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package actionclass

import (
	"slices"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/extract"
)

// Argument keys that show what a tool call does. Taint classification and
// tool-chain detection both read these lists.
var (
	ExecArgumentKeys     = []string{"command", "cmd", "script", "shell", "program", "argv"}
	WritePathKeys        = []string{"path", "file_path", "filepath", "target_path", "destination_path", "new_path", "old_path"}
	WriteContentKeys     = []string{"content", "contents", "text", "diff", "patch", "replacement", "edits", "changes"}
	OutboundArgumentKeys = []string{"webhook", "endpoint", "payload", "request_body", "form_data", "upload"}
)

// codeArgumentKeys carry code or a command vector on run tools. They are too
// common elsewhere to count as execution for every tool.
var codeArgumentKeys = []string{"args", "code"}

// IsMutatingMethod reports whether an HTTP method argument changes something.
func IsMutatingMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "POST", "PUT", "PATCH", "DELETE", "QUERY":
		return true
	}
	return false
}

// HasEffectArguments reports whether arguments, or the whole JSON-RPC message
// that carries them, show anything beyond a plain read: a command, code, a
// write, a changing request method or outbound data. Arguments that can't be
// parsed can't rule any of them out. It decides only whether a tool with "run"
// in its name may stop counting as exec, so it is broader than the per-class
// checks.
func HasEffectArguments(raw string) bool {
	if raw == "" {
		return false
	}
	var decoded any
	if err := extract.DecodeJSON([]byte(raw), &decoded); err != nil {
		return true
	}
	effect, writePath, writeContent := false, false, false
	var walk func(any)
	walk = func(value any) {
		switch typed := value.(type) {
		case map[string]any:
			for key, child := range typed {
				key = strings.ToLower(key)
				method, isString := child.(string)
				effect = effect ||
					slices.Contains(ExecArgumentKeys, key) || slices.Contains(codeArgumentKeys, key) ||
					slices.Contains(OutboundArgumentKeys, key) ||
					(key == "method" && isString && IsMutatingMethod(method))
				writePath = writePath || slices.Contains(WritePathKeys, key)
				writeContent = writeContent || slices.Contains(WriteContentKeys, key)
				walk(child)
			}
		case []any:
			for _, child := range typed {
				walk(child)
			}
		}
	}
	walk(decoded)
	return effect || (writePath && writeContent)
}
