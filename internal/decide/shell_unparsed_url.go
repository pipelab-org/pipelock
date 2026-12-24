// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package decide

import (
	"encoding/hex"
	"net/url"
	"regexp"
	"strings"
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
)

// readableDestinations returns the destinations named by raw, a scheme URL that
// url.Parse refuses, or ok=false when raw has none of the known shapes.
func readableDestinations(raw string) (urls []string, ok bool) {
	scheme, prefixLen, _, found := leadingScheme(raw)
	if !found {
		return nil, false
	}
	auth := authority(raw)
	tail := raw[prefixLen+len(auth):]

	userinfo, host := "", auth
	if at := strings.LastIndexByte(auth, '@'); at >= 0 {
		userinfo, host = auth[:at], auth[at+1:]
		if !userinfoRe.MatchString(userinfo) {
			return nil, false
		}
		userinfo = plainExpansionRe.ReplaceAllString(userinfo, "$$$1") + "@"
	}

	// "|" separates URLs in a sed expression or a table row. It is quoted here,
	// or the shell would have split the word, and no host contains one.
	if before, after, cut := strings.Cut(host, "|"); cut {
		if loc := schemeURLRe.FindStringIndex(after + tail); loc != nil {
			next := (after + tail)[loc[0]:]
			if _, err := url.Parse(next); err == nil {
				urls = append(urls, next)
			} else if urls, ok = readableDestinations(next); !ok {
				return nil, false
			}
		}
		host, tail = before, ""
	}
	host = trimURLClosers(host, tail)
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
		return nil, false
	}
	for _, h := range hosts {
		if h == "" || h[0] == ':' {
			continue
		}
		target := scheme + "://" + userinfo + h + escapeStrayPercents(tail)
		if _, err := url.Parse(target); err != nil {
			return nil, false
		}
		urls = append(urls, target)
	}
	return urls, true
}

// trimURLClosers drops punctuation that closes the text around a URL: a
// Markdown backtick, or the brace that ends ${BASE:-https://host}. A path may
// follow the brace, but nothing else may, because the shell would join it to
// the host.
func trimURLClosers(host, tail string) string {
	if tail == "" {
		if trimmed := strings.TrimRight(host, "`.,;:)"); strings.HasSuffix(strings.TrimRight(host, ".,;:)"), "`") {
			return trimmed
		}
	}
	if strings.Count(host, "}") == strings.Count(host, "{")+1 {
		return strings.TrimSuffix(host, "}")
	}
	return host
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
