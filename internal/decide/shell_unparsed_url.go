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
// expansion is the rest of the line when a $(, ${ or backtick opened before this
// host, and "" when none did. A brace list counts as one.
func shellReadings(text, expansion string) []string {
	hosts := append([]string{quoteJoinedHost(text)}, expansionHosts(expansion)...)
	if flat := removeLineEscapes(text); flat != text {
		plain := strings.ReplaceAll(text, `\`, "")
		hosts = append(hosts, quoteJoinedHost(flat), leadingHostRe.FindString(plain), quoteJoinedHost(plain))
	}
	return slices.DeleteFunc(hosts, func(h string) bool { return h == "" })
}

// leadingHostRe matches the host at the start of text.
var leadingHostRe = regexp.MustCompile(`^(?:[A-Za-z0-9._-]|[^\x00-\x7F])+(?::[0-9]+)?`)

// Limits on how far expansionHosts looks, so a long line of URLs stays cheap.
const (
	maxExpansionText    = 1024
	maxExpansionClosers = 32
)

// openExpansion returns the rest of the line from host when a shell expansion
// opened in prefix, so what follows the expansion can be joined to the host. A
// brace list, {a,"x"}.y.example, is one shell word, so only a "{" since the last
// space counts for that.
func openExpansion(prefix, rest, host string) string {
	field := prefix[strings.LastIndexAny(prefix, " \t\n")+1:]
	if !strings.Contains(field, "{") && !strings.Contains(prefix, "$(") &&
		!strings.Contains(prefix, "${") && !strings.Contains(prefix, "`") {
		return ""
	}
	i := strings.Index(rest, host)
	if host == "" || i < 0 {
		return ""
	}
	line, after, cut := strings.Cut(rest[i:], "\n")
	if cut {
		// A trailing odd backslash is a line continuation: the shell deletes
		// it and the newline, and the next field is part of this host.
		line = joinBackslashContinuation(line, after)
	}
	return expansionWindow(line)
}

// joinBackslashContinuation appends the next field when line ends in an
// unescaped backslash. An even number of backslashes leaves the newline as
// a word break, so the next line stays out of the host.
func joinBackslashContinuation(line, after string) string {
	n := 0
	for n < len(line) && line[len(line)-1-n] == '\\' {
		n++
	}
	if n%2 == 0 {
		return line
	}
	line = line[:len(line)-1]
	field, _, _ := strings.Cut(after, "\n")
	if i := strings.IndexAny(field, " \t"); i >= 0 {
		field = field[:i]
	}
	return line + field
}

// expansionWindow bounds a long line without dropping the end of a host.
// The bytes past the cap are not copied whole: a closer and the one token
// glued to it are kept, and a token that crosses the cap keeps its end.
// The blocklist and metadata checks read that end. Cutting it off lets the
// shell build a refused host the hook no longer sees.
func expansionWindow(line string) string {
	if len(line) <= maxExpansionText {
		return line
	}
	var b strings.Builder
	b.WriteString(line[:maxExpansionText])
	rest := line[maxExpansionText:]
	if strings.ContainsAny(line[:maxExpansionText], ")}`") {
		rest = appendGlueTail(&b, rest)
	}
	for range maxExpansionClosers {
		closer := strings.IndexAny(rest, ")}`")
		if closer < 0 {
			break
		}
		if delim := strings.IndexAny(rest, " \t;|&<>(/?#:"); delim >= 0 && delim < closer {
			rest = rest[delim+1:]
			continue
		}
		end := len(rest)
		if d := strings.IndexAny(rest[closer+1:], " \t;|&<>(/?#:"); d >= 0 {
			end = closer + 1 + d
		}
		b.WriteString(boundGlue(rest[closer:end]))
		rest = rest[end:]
	}
	return b.String()
}

// appendGlueTail keeps the end of a host token that the cap split, and
// returns the text after that token.
func appendGlueTail(b *strings.Builder, rest string) string {
	end := strings.IndexAny(rest, " \t;|&<>(/?#:")
	if end < 0 {
		end = len(rest)
	}
	b.WriteString(boundGlue(rest[:end]))
	return rest[end:]
}

// boundGlue returns token, or its closer and its end when token is long.
func boundGlue(token string) string {
	if len(token) <= maxExpansionText {
		return token
	}
	tail := token[len(token)-maxExpansionText:]
	if token[0] == ')' || token[0] == '}' || token[0] == '`' {
		return token[:1] + tail[1:]
	}
	return tail
}

// expansionHosts returns the hosts a shell can build when the host is what an
// expansion prints: $(echo "x" | cat).y.example is x.y.example. Closers aren't
// matched to their openers, because a subshell or a case pattern would need a
// shell parser and a wrong count hides a host. Text after any closer on the
// line is joined instead, and a host that nothing builds is only scanned.
func expansionHosts(line string) []string {
	head := leadingHostRe.FindString(line)
	if head == "" {
		return nil
	}
	rest := line[len(head):]
	if end := strings.TrimLeft(rest, `"'\`); end != "" && strings.IndexByte("/?#", end[0]) >= 0 {
		return nil // The expansion prints a path too, so nothing joins the host.
	}
	heads := []string{head}
	if joined := quoteJoinedHost(line); joined != "" {
		heads = append(heads, joined)
	}
	var hosts []string
	for range maxExpansionClosers {
		i := strings.IndexAny(rest, ")}`")
		if i < 0 {
			break
		}
		rest = rest[i+1:]
		// What follows the next URL joins that one.
		if next := strings.Index(rest, "://"); next >= 0 {
			rest = rest[:next]
		}
		glued := rest
		if end := strings.IndexAny(glued, " \t;|&<>(/?#:"); end >= 0 {
			glued = glued[:end]
		}
		glued = shellSyntaxRe.ReplaceAllString(glued, "")
		// A variable between two dots leaves both; it can only have held a label.
		glued = gluedHostRe.FindString(strings.ReplaceAll(glued, "..", "."))
		if glued == "" {
			continue
		}
		for _, h := range heads {
			hosts = append(hosts, h+glued)
		}
	}
	return hosts
}

// shellSyntaxRe matches what disappears from a word: a variable, which may be
// empty, and quotes, backslashes and closers.
var shellSyntaxRe = regexp.MustCompile(`\$\{?[A-Za-z0-9_]*\}?|["'\\)}` + "`" + `]`)

// gluedHostRe matches the part of a host at the start of text, with its escapes.
var gluedHostRe = regexp.MustCompile(`^(?:[A-Za-z0-9._~+=!*-]|[^\x00-\x7F]|%[0-9A-Fa-f]{2})+`)

// quotedHostRe matches a host whose text is closed by a quote.
var quotedHostRe = regexp.MustCompile(`^((?:[A-Za-z0-9._-]|[^\x00-\x7F])+(?::[0-9]+)?)[).,;}]*\\*["']`)

// quoteJoinedHost returns the host a shell builds when text goes on after a
// closing quote: the quote disappears and "x".y.example is one name. It returns
// "" when nothing is joined. A script means the quote as an end, so callers scan
// both readings. A closer ends this one, so the ".status" in
// get("https://api.example").status isn't read as part of a second host.
func quoteJoinedHost(text string) string {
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
		case '(':
			// A method call, as in get("...").json(). A shell can't join this.
			return ""
		case ')', '}', ']', '`', ',', ';', ':', '|', '&', '<', '>', '/', '?', '#', ' ', '\t':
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
