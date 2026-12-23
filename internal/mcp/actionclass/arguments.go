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

// Words that together say where a tool saves its result: output_path, saveTo,
// outdir, destinations.
var (
	destinationWords = []string{"output", "out", "destination", "dest", "target", "save", "write", "download", "export", "copy", "dump", "store"}
	placeWords       = []string{"path", "file", "filename", "filepath", "dir", "directory", "folder", "location", "bucket", "to", "into"}
)

// outputSelectors are the values that make a bare "output" key choose a format
// or a stream. Any other text there can be a file name.
var outputSelectors = []string{
	"", "json", "jsonl", "ndjson", "yaml", "yml", "xml", "csv", "tsv", "table", "text", "txt", "plain", "raw",
	"html", "markdown", "md", "full", "summary", "head", "tail", "stdout", "stderr", "log", "logs", "console", "-",
	"pretty", "compact", "wide", "name", "default", "auto", "verbose", "brief", "short", "long", "all", "both", "combined", "none", "true", "false",
	"text/plain", "text/html", "text/csv", "text/markdown", "text/xml",
	"application/json", "application/xml", "application/yaml", "application/x-ndjson",
}

// namesWriteDestination reports whether a key says where a tool should save its
// result. "output_format" doesn't, and a bare "output" does unless its value
// only selects a format or a stream.
func namesWriteDestination(key string, value any) bool {
	words := SplitWords(key)
	joined := singular(strings.Join(words, ""))
	switch joined {
	case "dest", "destination", "savea", "writea": // save_as and write_as, trimmed
		return true
	case "output", "out", "save", "download", "export", "dump":
		return !selectsOutput(value)
	}
	for _, place := range placeWords {
		// Only "output" is matched after other letters: the shorter words also
		// end oldest, restore and timeout.
		before, ok := strings.CutSuffix(joined, place)
		if ok && (slices.Contains(destinationWords, before) || strings.HasSuffix(before, "output")) {
			return true
		}
	}
	destination, place, address, sink := false, false, false, false
	for _, word := range words {
		word = singular(word)
		destination = destination || slices.Contains(destinationWords, word)
		place = place || slices.Contains(placeWords, word)
		address = address || word == "url" || word == "uri"
		// target_url and download_url can be where to read from; export_url and
		// export_target_url aren't.
		sink = sink || (slices.Contains(destinationWords, word) && word != "target" && word != "download")
	}
	for _, suffix := range []string{"url", "uri"} {
		before, ok := strings.CutSuffix(joined, suffix)
		if ok && (slices.Contains(destinationWords, before) || strings.HasSuffix(before, "output")) {
			destination, address = true, true
			sink = sink || (before != "target" && before != "download")
		}
	}
	return destination && place || address && sink
}

func singular(word string) string {
	if stem, ok := strings.CutSuffix(word, "ies"); ok {
		return stem + "y"
	}
	return strings.TrimSuffix(word, "s")
}

func selectsOutput(value any) bool { return selectsOutputAt(value, 0) }

// selectsOutputAt stops at a depth no format option reaches. Each nested
// "output" key starts its own walk, so an unbounded one would be quadratic.
func selectsOutputAt(value any, depth int) bool {
	if depth > extract.MaxExtractDepth {
		return false
	}
	switch typed := value.(type) {
	case string:
		return slices.Contains(outputSelectors, strings.ToLower(strings.TrimSpace(typed)))
	case []any:
		return !slices.ContainsFunc(typed, func(item any) bool { return !selectsOutputAt(item, depth+1) })
	case map[string]any:
		for key, item := range typed {
			if slices.ContainsFunc(SplitWords(key), func(word string) bool { return slices.Contains(placeWords, singular(word)) }) || !selectsOutputAt(item, depth+1) {
				return false
			}
		}
	}
	return true // a number, a boolean or null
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
