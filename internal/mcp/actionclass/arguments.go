// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package actionclass

import (
	"slices"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
)

// Argument keys that show what a tool call does. Taint classification and
// tool-chain detection both read these lists.
var (
	ExecArgumentKeys     = []string{"command", "cmd", "script", "shell", "program", "argv"}
	WritePathKeys        = []string{"path", "file_path", "filepath", "target_path", "destination_path", "new_path", "old_path"}
	WriteContentKeys     = []string{"content", "contents", "text", "diff", "patch", "replacement", "edits", "changes"}
	OutboundArgumentKeys = []string{"webhook", "endpoint", "payload", "request_body", "form_data", "upload"}
)

// runEffectKeyWords mark an argument key as carrying a command, code or
// outbound data on a tool with "run" in its name. They match by word, so
// shellCommand, command_line and webhook_url count too.
var runEffectKeyWords = slices.Concat(ExecArgumentKeys, []string{
	"args", "bash", "code", "exec",
	"body", "endpoint", "payload", "upload", "webhook",
})

// namesWriteDestination reports whether a key says where a tool should save its
// result, such as output_path, saveTo or destination. "output_format" doesn't,
// and a bare "output" does only when its value looks like a path.
func namesWriteDestination(key string, value any) bool {
	words := SplitWords(key)
	switch joined := strings.Join(words, ""); joined {
	case "dest", "destination", "saveto", "saveas", "writeto", "outfile", "outputfile", "outputpath", "outputdir", "savepath":
		return true
	case "output", "out":
		text, _ := value.(string)
		return strings.ContainsAny(text, `/\`)
	}
	destination, place := false, false
	for _, word := range words {
		switch word {
		case "output", "out", "dest", "destination", "save", "download", "export", "target", "write":
			destination = true
		case "path", "file", "filename", "filepath", "dir", "directory", "folder":
			place = true
		}
	}
	return destination && place
}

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
// in its name may stop counting as exec, so it matches keys by word and is
// broader than the per-class checks. A false match costs a refusal. textEffect
// sees each decoded key and string, so a JSON escape can't hide text it looks for.
func HasEffectArguments(raw string, textEffect func(string) bool) bool {
	if raw == "" {
		return false
	}
	// Duplicate object keys can hide an earlier mutating method or persistence
	// string from last-key-wins map decoding while a first-key-wins receiver
	// executes it. Fail closed as an effect.
	if jsonscan.ValidateKeys([]byte(raw), jsonscan.MaxDecoderNestingDepth) != nil {
		return true
	}
	var decoded any
	if err := extract.DecodeJSON([]byte(raw), &decoded); err != nil {
		return true
	}
	effect, writePath, writeContent := false, false, false
	var walk func(any)
	walk = func(value any) {
		switch typed := value.(type) {
		case string:
			effect = effect || textEffect(typed)
		case map[string]any:
			for key, child := range typed {
				method, isString := child.(string)
				effect = effect || textEffect(key) ||
					NameHasWord(key, runEffectKeyWords...) ||
					namesWriteDestination(key, child) ||
					slices.Contains(OutboundArgumentKeys, strings.Join(SplitWords(key), "_")) ||
					(NameHasWord(key, "method") && isString && IsMutatingMethod(method))
				writePath = writePath || NameHasWord(key, WritePathKeys...)
				writeContent = writeContent || NameHasWord(key, WriteContentKeys...)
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
