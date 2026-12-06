// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"strconv"
	"strings"
)

// The command write reader replaces a command substitution, or a pipeline
// stage, that only prints text with the text it prints, so a path spelled
// through echo or printf is a definite target. It does so only for output it
// reproduces byte for byte as bash's echo and printf builtins print it
// (bash(1), SHELL BUILTIN COMMANDS: echo and printf). Every other form is
// refused, and a refused substitution used where a command writes is a write
// the text does not show (see cwWalker.recordDynamicWrite).

// printEscapeMode selects which backslash escapes a context decodes.
type printEscapeMode uint8

const (
	// escapePrintfFormat is a printf format: \" \' \? stand for the
	// character, \NNN takes one to three octal digits, and \c is text.
	escapePrintfFormat printEscapeMode = iota
	// escapePrintfB is a %b argument: \0NNN or \NNN, and \c ends all output.
	escapePrintfB
	// escapeEcho is echo -e: \0NNN only, and \c ends all output.
	escapeEcho
)

// echoPrintfOutput returns the exact standard output of the bash builtin
// echo or printf run with the static words args, args[0] being the command
// word. ok is false for another command, for output that holds a NUL byte,
// and for any form whose output depends on what this reader does not model:
// a backslash echo prints as written (a POSIX sh such as dash, or bash with
// xpg_echo, reads it as an escape), \u and \U (locale dependent), and printf
// options, flags, widths and conversions other than %%, %s, %b and %c.
func echoPrintfOutput(args []string) (out string, ok bool) {
	if len(args) == 0 {
		return "", false
	}
	switch strings.TrimPrefix(args[0], `\`) {
	case "echo":
		out, ok = echoOutput(args[1:])
	case "printf":
		out, ok = printfOutput(args[1:])
	default:
		return "", false
	}
	if !ok || strings.IndexByte(out, 0) >= 0 {
		return "", false
	}
	return out, true
}

// isEchoOptionWord reports a word bash's echo reads as options: a dash
// followed only by n, e and E.
func isEchoOptionWord(a string) bool {
	return len(a) > 1 && a[0] == '-' && strings.Trim(a[1:], "neE") == ""
}

func echoOutput(args []string) (string, bool) {
	newline, escapes := true, false
	for len(args) > 0 && isEchoOptionWord(args[0]) {
		for _, c := range args[0][1:] {
			switch c {
			case 'n':
				newline = false
			case 'e':
				escapes = true
			case 'E':
				escapes = false
			}
		}
		args = args[1:]
	}
	text := strings.Join(args, " ")
	if strings.ContainsRune(text, '\\') {
		if !escapes {
			return "", false
		}
		decoded, stop, ok := decodePrintEscapes(text, escapeEcho)
		if !ok {
			return "", false
		}
		if stop {
			return decoded, true
		}
		text = decoded
	}
	if newline {
		text += "\n"
	}
	return text, true
}

// printfOutput reads printf's format the way bash does: the format is
// reused while arguments remain and a pass consumed one, a missing argument
// reads as empty, and a format without conversions ignores its arguments.
func printfOutput(args []string) (string, bool) {
	endOpts := false
	if len(args) > 0 && args[0] == "--" {
		args, endOpts = args[1:], true
	}
	if len(args) == 0 {
		// A usage error: nothing on standard output.
		return "", true
	}
	format, rest := args[0], args[1:]
	if !endOpts && strings.HasPrefix(format, "-") {
		// An option (-v assigns instead of printing) or an invalid one.
		return "", false
	}
	var b strings.Builder
	for {
		used, stop, ok := printfPass(&b, format, &rest)
		if !ok {
			return "", false
		}
		if stop || used == 0 || len(rest) == 0 {
			return b.String(), true
		}
	}
}

// printfPass writes one pass of format, consuming arguments from args. used
// counts the arguments it consumed; stop reports a \c in a %b argument.
func printfPass(b *strings.Builder, format string, args *[]string) (used int, stop, ok bool) {
	next := func() string {
		if len(*args) == 0 {
			return ""
		}
		a := (*args)[0]
		*args = (*args)[1:]
		used++
		return a
	}
	for i := 0; i < len(format); i++ {
		switch format[i] {
		case '\\':
			text, end, _, escOK := decodePrintEscape(format, i, escapePrintfFormat)
			if !escOK {
				return 0, false, false
			}
			b.WriteString(text)
			i = end - 1
		case '%':
			if i+1 >= len(format) {
				return 0, false, false
			}
			i++
			switch format[i] {
			case '%':
				b.WriteByte('%')
			case 's':
				b.WriteString(next())
			case 'b':
				decoded, stopped, decOK := decodePrintEscapes(next(), escapePrintfB)
				if !decOK {
					return 0, false, false
				}
				b.WriteString(decoded)
				if stopped {
					return used, true, true
				}
			case 'c':
				a := next()
				if a == "" {
					// bash prints a NUL byte for a missing or empty argument.
					b.WriteByte(0)
				} else if a[0] >= 0x80 {
					// A multibyte character's length depends on the locale.
					return 0, false, false
				} else {
					b.WriteByte(a[0])
				}
			default:
				return 0, false, false
			}
		default:
			b.WriteByte(format[i])
		}
	}
	return used, false, true
}

// decodePrintEscapes decodes every backslash escape in s. stop reports a \c
// that ends the output.
func decodePrintEscapes(s string, mode printEscapeMode) (out string, stop, ok bool) {
	if !strings.ContainsRune(s, '\\') {
		return s, false, true
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		text, end, stopped, escOK := decodePrintEscape(s, i, mode)
		if !escOK {
			return "", false, false
		}
		if stopped {
			return b.String(), true, true
		}
		b.WriteString(text)
		i = end - 1
	}
	return b.String(), false, true
}

// decodePrintEscape decodes the escape starting with the backslash at s[i],
// returning its text and the index after it. An escape the context does not
// define prints as written, backslash included.
func decodePrintEscape(s string, i int, mode printEscapeMode) (text string, end int, stop, ok bool) {
	if i+1 >= len(s) {
		return `\`, i + 1, false, true
	}
	c := s[i+1]
	switch c {
	case '\\':
		return `\`, i + 2, false, true
	case 'a':
		return "\a", i + 2, false, true
	case 'b':
		return "\b", i + 2, false, true
	case 'e', 'E':
		return "\x1b", i + 2, false, true
	case 'f':
		return "\f", i + 2, false, true
	case 'n':
		return "\n", i + 2, false, true
	case 'r':
		return "\r", i + 2, false, true
	case 't':
		return "\t", i + 2, false, true
	case 'v':
		return "\v", i + 2, false, true
	case '"', '\'', '?':
		if mode == escapePrintfFormat {
			return string(c), i + 2, false, true
		}
	case 'c':
		if mode != escapePrintfFormat {
			return "", i + 2, true, true
		}
	case 'x':
		j := i + 2
		for j < len(s) && j < i+4 && isHexDigit(s[j]) {
			j++
		}
		if j == i+2 {
			return `\x`, i + 2, false, true
		}
		v, err := strconv.ParseUint(s[i+2:j], 16, 8)
		if err != nil {
			return "", 0, false, false
		}
		return string([]byte{byte(v)}), j, false, true
	case 'u', 'U':
		return "", 0, false, false
	case '0', '1', '2', '3', '4', '5', '6', '7':
		start := i + 1
		switch {
		case mode == escapePrintfFormat:
		case c == '0':
			start = i + 2
		case mode == escapePrintfB:
		default:
			// echo -e reads octal only after \0.
			return `\` + string(c), i + 2, false, true
		}
		j := start
		for j < len(s) && j < start+3 && s[j] >= '0' && s[j] <= '7' {
			j++
		}
		if j == start {
			return "\x00", j, false, true
		}
		// A value past one byte is refused: bash's handling of it is not
		// modeled.
		v, err := strconv.ParseUint(s[start:j], 8, 8)
		if err != nil {
			return "", 0, false, false
		}
		return string([]byte{byte(v)}), j, false, true
	}
	return `\` + string(c), i + 2, false, true
}
