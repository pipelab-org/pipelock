// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package decide

import (
	"encoding/hex"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Text extracted from a command is often not a URL as written. The shell has
// yet to expand it (http://localhost:${PORT}/), or a URL sits inside JSON, a
// format string or a sed expression. Refusing all of it stops ordinary work, but
// guessing at arbitrary text would let a host be assembled past the checks. So
// only the shapes below are read. Each names its host outright, or leaves it
// unknown the way $HOST already does. Everything else stays refused.

const (
	hostText       = `[A-Za-z0-9._-]+`
	plainExpansion = `\$\{[A-Za-z_][A-Za-z0-9_]*\}`
)

var (
	// plainExpansionRe matches ${NAME}, which means the same as $NAME.
	plainExpansionRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

	// placeholderRe matches a single {name}. A template leaves it for later;
	// curl drops the braces.
	placeholderRe = regexp.MustCompile(`\{([A-Za-z0-9_-]+)\}`)

	// defaultHostRe matches a host that is one expansion with a default, such as
	// ${HOST:-localhost}. Group 1 is the default.
	defaultHostRe = regexp.MustCompile(`^\$\{[A-Za-z_][A-Za-z0-9_]*:?[-=](` + hostText + `)\}$`)

	// unknownPortRe matches a port the shell or a format string fills in:
	// $PORT, ${PORT}, ${PORT:-3000} or %d.
	unknownPortRe = regexp.MustCompile(`:(?:\$[A-Za-z_][A-Za-z0-9_]*|\$\{[A-Za-z_][A-Za-z0-9_]*(?::?[-=][0-9]+)?\}|%[ds])$`)

	// readableHostRe matches a host that is literal text or an IPv6 literal,
	// with an optional port.
	readableHostRe = regexp.MustCompile(`^(?:` + hostText + `|\[[0-9A-Fa-f:.]+\])(?::[0-9]*)?$`)

	// expandedHostRe matches a host built from literal text, $NAME and {name}.
	expandedHostRe = regexp.MustCompile(`^(?:` + hostText + `|` + plainExpansion + `|\{[A-Za-z0-9_-]+\})+(?::[0-9]*)?$`)

	// userinfoRe matches userinfo built from literal text and $NAME.
	userinfoRe = regexp.MustCompile(`^(?:[A-Za-z0-9._~:-]|` + plainExpansion + `)*$`)

	// pipeFlagRe matches the flags glued on after a sed expression's last
	// "|", such as g, i, or p in s|http://old.example|https://new.example|g.
	// A longer letter-only word is a host, so it is not a flag.
	pipeFlagRe = regexp.MustCompile(`^[gpiI]{0,3}$`)
)

// readableDestinations returns the destinations named by raw, a scheme URL that
// url.Parse refuses, or ok=false when raw has none of the known shapes.
// A "|" list is walked in a loop. More destinations than
// maxShellDestinationURLs is a refusal, the same cap as one command: a long
// list must not be scanned past the point where the command would already
// have been denied, and it must not grow the call stack.
func readableDestinations(raw string) ([]string, bool) {
	var out []string
	cur := raw
	for {
		urls, next, parsed, ok := readOneReadable(cur)
		if !ok {
			return nil, false
		}
		n := len(urls)
		if parsed {
			n++
		}
		if len(out)+n > maxShellDestinationURLs {
			return nil, false
		}
		out = append(out, urls...)
		if next == "" || parsed {
			if parsed {
				out = append(out, next)
			}
			return out, true
		}
		if len(next) >= len(cur) {
			return nil, false
		}
		cur = next
	}
}

// readOneReadable reads the destination at the start of raw. next is the
// scheme URL after a "|" in the host, and parsed reports that next is already
// a URL url.Parse accepts. ok is false when this piece is not a known shape.
func readOneReadable(raw string) (urls []string, next string, parsed bool, ok bool) {
	scheme, prefixLen, _, found := leadingScheme(raw)
	if !found {
		return nil, "", false, false
	}
	auth := authority(raw)
	tail := raw[prefixLen+len(auth):]

	userinfo, host := "", auth
	if at := strings.LastIndexByte(auth, '@'); at >= 0 {
		userinfo, host = auth[:at], auth[at+1:]
		if !userinfoRe.MatchString(userinfo) {
			return nil, "", false, false
		}
		userinfo = plainExpansionRe.ReplaceAllString(userinfo, "$$$1") + "@"
	}

	// "|" separates URLs in a sed expression or a table row. It is quoted here,
	// or the shell would have split the word, and no host contains one.
	// A remainder that doesn't start with a scheme URL is a sed flag ("g") or
	// it is text this reader did not understand. The flag is dropped. Anything
	// else stays refused: dropping it would allow a metadata address or a
	// blocked host that was written on the right of the "|".
	if before, after, cut := strings.Cut(host, "|"); cut {
		rest := after + tail
		if loc := schemeURLRe.FindStringIndex(rest); loc != nil && loc[0] == 0 {
			next = rest
			_, err := url.Parse(next)
			parsed = err == nil
		} else if !pipeFlagRe.MatchString(rest) {
			return nil, "", false, false
		}
		host, tail = before, ""
	}
	host = trimURLClosers(host)
	host = unknownPortRe.ReplaceAllString(host, "")
	if m := defaultHostRe.FindStringSubmatch(host); m != nil {
		host = m[1]
	}

	var hosts []string
	switch {
	case readableHostRe.MatchString(host):
		hosts = []string{host}
	case expandedHostRe.MatchString(host):
		// Read ${NAME} as unknown and as empty: an unset name joins the text
		// on either side of it.
		hosts = []string{
			placeholderRe.ReplaceAllString(plainExpansionRe.ReplaceAllString(host, "$$$1"), "$1"),
			placeholderRe.ReplaceAllString(plainExpansionRe.ReplaceAllString(host, ""), "$1"),
		}
	default:
		return nil, "", false, false
	}
	for _, h := range hosts {
		if h == "" || h[0] == ':' {
			continue
		}
		target := scheme + "://" + userinfo + h + escapeStrayPercents(tail)
		if _, err := url.Parse(target); err != nil {
			return nil, "", false, false
		}
		urls = append(urls, target)
	}
	return urls, next, parsed, true
}

// trimURLClosers drops the brace that ends ${BASE:-https://host}. A path may
// follow the brace, but nothing else may, because the shell would join it to
// the host.
func trimURLClosers(host string) string {
	if strings.Count(host, "}") == strings.Count(host, "{")+1 {
		return strings.TrimSuffix(host, "}")
	}
	return host
}

// hostJoiningEscapes returns the host formed by removing \n, \r and \t from
// host, the way a JSON or source-text decoder turns those escapes into
// characters that a URL parser then strips. The result is cut at the first
// byte that cannot appear in a host or spell part of one. It returns "" when nothing was removed
// or no host remains. Callers scan this reading as well as the reading that
// stops at the escape.
func hostJoiningEscapes(host string) string {
	flat := removeLineEscapes(host)
	if flat == host {
		return ""
	}
	n := 0
	for n < len(flat) {
		c := flat[n]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c >= utf8.RuneSelf {
			n++
			continue
		}
		break
	}
	if n < len(flat) && flat[n] == ':' {
		p := n + 1
		for p < len(flat) && flat[p] >= '0' && flat[p] <= '9' {
			p++
		}
		n = p
	}
	// Another escape can spell more of the host, so the part read so far is not
	// the whole name. Keep it up to the next delimiter: the URL check reads or
	// refuses it. An escaped quote ends the text.
	rest := flat[n:]
	if strings.HasPrefix(rest, "%") ||
		(strings.HasPrefix(rest, `\`) && !strings.HasPrefix(rest, `\"`) && !strings.HasPrefix(rest, `\'`)) {
		if end := strings.IndexAny(rest, "\"'`,;()[]{}<>"); end >= 0 {
			rest = rest[:end]
		}
		return flat[:n] + rest
	}
	if n == 0 {
		return ""
	}
	return flat[:n]
}

// removeLineEscapes returns text without its \n, \r and \t escapes.
func removeLineEscapes(text string) string {
	if !strings.Contains(text, `\`) {
		return text
	}
	var b strings.Builder
	for i := 0; i < len(text); {
		if text[i] == '\\' && i+1 < len(text) {
			switch text[i+1] {
			case 'n', 'r', 't':
				i += 2
				continue
			}
		}
		b.WriteByte(text[i])
		i++
	}
	return b.String()
}

// shellReadings returns the hosts a shell makes of text, beyond the host that a
// script would read. A shell removes quotes and joins what is on either side.
// Outside quotes it also drops a backslash and keeps the letter, so \n is an n.
// commandDepth and paramDepth count $( and ${ still open in the text before
// this host. Only those closers are deleted; a ")" or "}" in Python, Node or
// JSON is not one of them.
func shellReadings(text string, commandDepth, paramDepth int) []string {
	hosts := []string{quoteJoinedHost(text, commandDepth, paramDepth)}
	if flat := removeLineEscapes(text); flat != text {
		plain := strings.ReplaceAll(text, `\`, "")
		hosts = append(hosts, quoteJoinedHost(flat, commandDepth, paramDepth), leadingHostRe.FindString(plain), quoteJoinedHost(plain, commandDepth, paramDepth))
	}
	return slices.DeleteFunc(hosts, func(h string) bool { return h == "" })
}

// leadingHostRe matches the host at the start of text.
var leadingHostRe = regexp.MustCompile(`^(?:[A-Za-z0-9._-]|[^\x00-\x7F])+(?::[0-9]+)?`)

// expFrame is one $( or ${ whose closer is still ahead. Quotes outside it are
// restored when it closes: bash suspends them for the body.
type expFrame struct {
	kind     byte
	inSingle bool
	inDouble bool
}

// openExpansions counts unclosed $( and ${ introductions in prefix.
// Quotes are tracked so a ")" inside them is not a closer, and so a $(
// inside double quotes still counts. Single-quoted text hides both.
func openExpansions(prefix string) (commandDepth, paramDepth int) {
	var stack []expFrame
	inSingle, inDouble := false, false
	for i := 0; i < len(prefix); i++ {
		c := prefix[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if c == '\\' && i+1 < len(prefix) {
			n := prefix[i+1]
			if !inDouble || n == '$' || n == '`' || n == '"' || n == '\\' || n == '\n' {
				i++
				continue
			}
		}
		switch {
		case inDouble && c == '"':
			inDouble = false
			continue
		case !inDouble && c == '\'':
			inSingle = true
			continue
		case !inDouble && c == '"':
			inDouble = true
			continue
		}
		if c == '$' && i+1 < len(prefix) && (prefix[i+1] == '(' || prefix[i+1] == '{') {
			stack = append(stack, expFrame{kind: prefix[i+1], inSingle: inSingle, inDouble: inDouble})
			inSingle, inDouble = false, false
			i++
			continue
		}
		if inDouble {
			continue
		}
		if len(stack) == 0 {
			continue
		}
		top := stack[len(stack)-1]
		if (c == ')' && top.kind == '(') || (c == '}' && top.kind == '{') {
			stack = stack[:len(stack)-1]
			inSingle, inDouble = top.inSingle, top.inDouble
		}
	}
	for _, frame := range stack {
		if frame.kind == '(' {
			commandDepth++
		} else {
			paramDepth++
		}
	}
	return commandDepth, paramDepth
}

// quotedHostRe matches a host whose text is closed by a quote.
var quotedHostRe = regexp.MustCompile(`^((?:[A-Za-z0-9._-]|[^\x00-\x7F])+(?::[0-9]+)?)[).,;}]*\\*["']`)

// quoteJoinedHost returns the host a shell builds when text goes on after a
// closing quote: the quote disappears and "x".y.example is one name. It is also
// how $(echo "x").y.example reads. It returns "" when nothing is joined.
// A script means the quote as an end, so callers scan both readings.
// commandDepth and paramDepth are the unclosed $( and ${ counts from
// openExpansions. A ")" or "}" closes one of those and disappears. Any other
// ")" or "}", and a "]", stays in the word, so it ends this reading: deleting
// it would turn get("https://metadata.google").internal into the metadata name.
func quoteJoinedHost(text string, commandDepth, paramDepth int) string {
	m := quotedHostRe.FindStringSubmatch(text)
	if m == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString(m[1])
	rest := text[len(m[1]):]
walk:
	for i := 0; i < len(rest); i++ {
		switch c := rest[i]; c {
		case '"', '\'':
		case ')':
			if commandDepth == 0 {
				break walk
			}
			commandDepth--
		case '}':
			if paramDepth == 0 {
				break walk
			}
			paramDepth--
		case ']':
			// A shell keeps "]". It is not a quote and it does not close $( or ${.
			break walk
		case '(':
			// A method call, as in get("...").json(). A shell can't join this.
			return ""
		case ',', ';', ':', '|', '&', '<', '>':
			break walk
		case '\\':
			end := i
			for end < len(rest) && rest[end] == '\\' {
				end++
			}
			if end < len(rest) && strings.IndexByte("nrt", rest[end]) >= 0 {
				break walk
			}
			if end == len(rest) || (rest[end] != '"' && rest[end] != '\'') {
				b.WriteByte(c)
				continue
			}
			i = end
		default:
			b.WriteByte(c)
		}
	}
	if b.String() == m[1] {
		return ""
	}
	return b.String()
}

// scriptTextHostRe matches a host followed by what ends a URL in a script, JSON
// or prose: a quote, an angle bracket or an escaped line break or quote. A quote
// followed by more of a name isn't an end, because a shell joins the two.
var scriptTextHostRe = regexp.MustCompile(`^(` + hostText + `(?::[0-9]+)?)[).,;}]*(?:["'<>](?:[^A-Za-z0-9._"'$` + "`" + `{\\-]|$)|\\[nrt]|\\["'](?:[^A-Za-z0-9._"'$` + "`" + `{\\-]|$))`)

var quoteRemover = strings.NewReplacer(`"`, "", `'`, "")

// scriptTextHost returns the host at the start of text cut from a script. When
// its end isn't clear it returns the text with quotes removed, the way a shell
// joins "a"b.example.
func scriptTextHost(text string) string {
	if m := scriptTextHostRe.FindStringSubmatch(text); m != nil {
		return m[1]
	}
	return quoteRemover.Replace(text)
}

// escapeStrayPercents escapes each "%" that does not start a two-digit escape,
// which is how a client sends one ("/items/%s").
func escapeStrayPercents(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		b.WriteByte(s[i])
		if s[i] != '%' {
			continue
		}
		if i+2 < len(s) {
			if _, err := hex.DecodeString(s[i+1 : i+3]); err == nil {
				continue
			}
		}
		b.WriteString("25")
	}
	return b.String()
}
