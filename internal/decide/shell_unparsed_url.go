// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package decide

import (
	"encoding/hex"
	"fmt"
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
// expansionReader reads the hosts that a $(...), ${...} or backticks build.
func shellReadings(text string) []string {
	hosts := []string{quoteJoinedHost(text)}
	if flat := removeLineEscapes(text); flat != text {
		plain := strings.ReplaceAll(text, `\`, "")
		hosts = append(hosts, quoteJoinedHost(flat), leadingHostRe.FindString(plain), quoteJoinedHost(plain))
	}
	return slices.DeleteFunc(hosts, func(h string) bool { return h == "" })
}

// leadingHostRe matches the host at the start of text.
var leadingHostRe = regexp.MustCompile(`^(?:[A-Za-z0-9._-]|[^\x00-\x7F])+(?::[0-9]+)?`)

const (
	// maxExpansionHosts is the most hosts one command's expansions may build.
	// They are guesses, so they don't count against maxShellDestinationURLs.
	maxExpansionHosts = 256

	// maxFieldClosers is the most closers one run of text may hold.
	maxFieldClosers = 64

	// fieldEnd is what ends the text a shell joins to an expansion, and what
	// ends a host.
	fieldEnd = " \t\n;|&<>(/?#:"

	// lineJoin is a line break the shell deletes.
	lineJoin = "\\\n"
)

// expansionHosts collects the hosts that expansions can build in one command.
type expansionHosts struct {
	urls    []string
	seen    map[string]struct{}
	refused bool
}

// add records a host. With no room for it the command is refused, because a host
// that isn't scanned could be the one the shell builds. It reports false then.
func (e *expansionHosts) add(host string) bool {
	raw := "http://" + host
	if _, ok := e.seen[raw]; ok {
		return true
	}
	if len(e.urls) >= maxExpansionHosts {
		e.refuse(host)
		return false
	}
	if e.seen == nil {
		e.seen = make(map[string]struct{})
	}
	e.seen[raw] = struct{}{}
	e.urls = append(e.urls, raw)
	return true
}

// refuse records a destination no reader accepts, so the command is refused as
// one whose host can't be read. It is added past the limit too.
func (e *expansionHosts) refuse(head string) {
	if e.refused {
		return
	}
	e.refused = true
	e.urls = append(e.urls, "http://"+head+"${...}")
}

// expansionReader finds the hosts a shell builds when a URL is what an expansion
// prints: $(echo "http://x" | cat).y.example is x.y.example. It reads one word,
// and its URLs must be passed to read in order.
//
// Closers aren't matched to their openers, because a subshell or a case pattern
// would need a shell parser and a wrong count hides a host. Text after any later
// closer is joined instead, and a host that nothing builds is only scanned.
type expansionReader struct {
	word    string
	flat    string // word without its continued-line breaks, once one is needed
	into    *expansionHosts
	pos     int  // word is read up to here
	opened  bool // a $(, ${ or backtick came before pos
	inBrace bool // a "{" came since the last space: {a,"x"}.y is one word
	ticks   int  // backticks before pos
	joins   int  // continued-line breaks before pos
	done    map[string]int
}

func (r *expansionReader) advance(to int) {
	text := r.word[r.pos:to]
	r.pos = to
	r.ticks += strings.Count(text, "`")
	r.joins += strings.Count(text, lineJoin)
	r.opened = r.opened || r.ticks > 0 || strings.Contains(text, "$(") || strings.Contains(text, "${")
	if i := strings.LastIndexAny(text, " \t\n"); i >= 0 {
		r.inBrace = false
		text = text[i:]
	}
	r.inBrace = r.inBrace || strings.Contains(text, "{")
}

// read adds the hosts built from the URL at start. raw is the URL's host with
// everything up to the next space, slash, "?" or "#".
//
// When raw is a host url.Parse accepts, it is scanned as written, and the rest of
// the line is read for joined hosts. When it isn't, only the looser reading in
// scriptTextHost lets the command through, so nothing may be skipped: the rest of
// the word is read, and text that can't be read refuses the command. Reaching a
// limit refuses it either way.
func (r *expansionReader) read(start int, raw string) {
	r.advance(start)
	i := strings.Index(r.word[start:], raw)
	if raw == "" || i < 0 || (!r.opened && !r.inBrace) {
		return
	}
	at := start + i
	_, err := url.Parse("http://" + raw)
	whole := err != nil
	text, end := r.word[at:], len(r.word)
	if whole {
		if r.flat == "" {
			r.flat = strings.ReplaceAll(r.word, lineJoin, "")
		}
		text = r.flat[at-r.joins*len(lineJoin):]
	} else {
		r.into.add(raw)
		text, _, _ = strings.Cut(text, "\n")
		end = at + len(text)
	}
	head := leadingHostRe.FindString(text)
	if head == "" {
		return
	}
	rest := text[len(head):]
	if tail := strings.TrimLeft(rest, `"'\`); tail != "" && strings.IndexByte("/?#", tail[0]) >= 0 {
		return // The expansion prints a path too, so nothing joins the host.
	}
	heads := []string{head}
	if joined := quoteJoinedHost(text); joined != "" {
		heads = append(heads, joined)
	}
	// The first of several equal URLs has already read what follows the others.
	// Only a URL read the same way counts, because the other way skips more.
	key := fmt.Sprint(whole, heads)
	if r.done[key] >= end {
		return
	}
	if r.done == nil {
		r.done = make(map[string]int)
	}
	r.done[key] = end
	if !r.join(heads, rest) && whole {
		r.into.refuse(head)
	}
}

// join adds each head joined to the text after each closer in rest. It reports
// false when some of that text can't be known. Past a limit it refuses the command.
func (r *expansionReader) join(heads []string, rest string) bool {
	readable := true
	ticks := r.ticks
	for rest != "" {
		field, next := rest, byte(0)
		if i := strings.IndexAny(rest, fieldEnd); i >= 0 {
			field, next = rest[:i], rest[i]
			rest = rest[i+1:]
		} else {
			rest = ""
		}
		var closers []int // Counted before any is read, so a long field stays cheap.
		last := -1
		for i := 0; i < len(field); i++ {
			switch c := field[i]; {
			case c == '`' && (i == 0 || field[i-1] != '\\'):
				ticks++
				if ticks%2 == 1 {
					// This one opens a command whose output joins the closer.
					if last >= 0 {
						if _, all := gluedHost(field[last+1 : i]); all {
							readable = false
						}
					}
					continue
				}
			case c != ')' && c != '}' && c != '`':
				continue
			}
			last = i
			if i+1 < len(field) && strings.IndexByte(")}", field[i+1]) >= 0 {
				continue // The next closer has the same text after it.
			}
			if closers = append(closers, i); len(closers) > maxFieldClosers {
				r.into.refuse(heads[0])
				return true
			}
		}
		for _, i := range closers {
			glue, all := gluedHost(field[i+1:])
			if next == '(' && all {
				// A "$(" prints text that isn't known. Anything else is a call,
				// as in get("...").json(), which a shell can't join.
				readable = readable && !strings.HasSuffix(field, "$")
				continue
			}
			if glue == "" {
				continue
			}
			for _, h := range heads {
				if !r.into.add(h + glue) {
					return true
				}
			}
		}
	}
	return readable
}

// gluedHost returns the part of a host that text adds to the host before it,
// and whether that is all of text.
func gluedHost(text string) (glue string, all bool) {
	text = shellSyntaxRe.ReplaceAllString(text, "")
	// A variable between two dots leaves both; it can only have held a label.
	text = strings.ReplaceAll(text, "..", ".")
	glue = gluedHostRe.FindString(text)
	return glue, glue == text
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
