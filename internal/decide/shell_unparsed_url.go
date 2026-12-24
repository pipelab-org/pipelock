// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package decide

import (
	"encoding/hex"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Text extracted from a command is often not a URL as written. The shell has
// yet to expand it (http://localhost:${PORT}/), or it is JSON, a format string
// or a sed expression with a URL inside. A client rejects such text or connects
// to something the hook can't know, exactly as it can't know $HOST. So the text
// alone is no reason to refuse the command: readableDestinations returns every
// destination that can still be read in it, and each gets the ordinary scan.

// expansionRe matches a parameter expansion. Group 1 is the name and group 2 the
// word of the forms that can supply one: ${x:-word}, ${x:=word}, ${x:+word}.
var expansionRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?[-=+]([^{}]*)|[^{}]*)\}`)

// bracketedHostRe matches the IPv6 literal text starts with.
var bracketedHostRe = regexp.MustCompile(`^\[[0-9A-Fa-f:.%]+\]`)

// dottedHostRe matches a dotted name or IPv4 address inside other text, such as
// the default value in ${HOST:-api.vendor.example}.
var dottedHostRe = regexp.MustCompile(`[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+`)

// leadingHostRe matches the host characters text starts with.
var leadingHostRe = regexp.MustCompile(`^[A-Za-z0-9._-]+`)

// hostPunctuation drops the characters that make a host unparseable and are
// not part of any name: braces around a value, and quoting left by a format.
var hostPunctuation = strings.NewReplacer("{", "", "}", "", "`", "", "%", "")

// readableDestinations returns parseable URLs for the destinations in raw, a
// scheme URL that url.Parse refuses. ok is false when raw names several hosts
// that would have to be enumerated, or more of them than one command may name.
// Both stay a refusal.
func readableDestinations(raw string) (urls []string, ok bool) {
	return appendReadableDestinations(nil, raw)
}

func appendReadableDestinations(urls []string, raw string) ([]string, bool) {
	scheme, prefixLen, _, found := leadingScheme(raw)
	if !found {
		return nil, false
	}
	rest := raw[prefixLen:]
	auth := authority(raw)
	tail := escapeStrayPercents(rest[len(auth):])

	// The separator in "https://a|https://b" ends one URL and starts another.
	if next := schemeURLRe.FindStringIndex(rest); next != nil {
		following := rest[next[0]:]
		if _, err := url.Parse(following); err == nil {
			urls = append(urls, following)
		} else if urls, found = appendReadableDestinations(urls, following); !found {
			return nil, false
		}
	}

	userinfo := ""
	host := auth
	if at := strings.LastIndexByte(auth, '@'); at >= 0 {
		userinfo, host = escapeUserinfo(auth[:at])+"@", auth[at+1:]
	}
	// curl decodes a percent-encoded host before it connects.
	host = decodePercents(host)
	bare := expansionRe.ReplaceAllString(host, "")
	switch {
	case strings.Contains(bare, "${"):
		// An expansion holding "/", "?" or "#" runs past what was read as
		// the host, so the end of the host is unknown.
		return nil, false
	case strings.Contains(bare, "{") && (strings.Contains(host, ",") || strings.Contains(host, "..")):
		// {a,b} and {1..3} name several hosts, for the shell and for curl.
		return nil, false
	case strings.Contains(host, `\`):
		// \x2e and \u002e are a dot to the program that reads this text.
		return nil, false
	}

	// Each reading of an expansion the text itself supplies: its name kept as
	// an unknown, its word, and nothing.
	var hosts []string
	for _, reading := range []string{expansionRe.ReplaceAllString(host, "$$$1"), expansionRe.ReplaceAllString(host, "$2"), bare} {
		hosts = append(hosts, hostPunctuation.Replace(reading), leadingHostRe.FindString(reading), bracketedHostRe.FindString(reading))
		hosts = append(hosts, dottedHostRe.FindAllString(reading, -1)...)
		hosts = append(hosts, rawMetadataLiterals(reading)...)
	}
	slices.Sort(hosts)
	for _, h := range slices.Compact(hosts) {
		if h == "" {
			continue
		}
		if len(urls) > maxShellDestinationURLs {
			return nil, false
		}
		for _, candidate := range []string{
			scheme + "://" + userinfo + h + tail,
			scheme + "://" + h,
		} {
			if _, err := url.Parse(candidate); err == nil {
				if !slices.Contains(urls, candidate) {
					urls = append(urls, candidate)
				}
				break
			}
		}
	}
	return urls, true
}

// escapeStrayPercents escapes each "%" that does not start a two-digit escape,
// which is how a client sends one ("/items/%s").
func escapeStrayPercents(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		b.WriteByte(s[i])
		if s[i] == '%' && !validEscape(s[i:]) {
			b.WriteString("25")
		}
	}
	return b.String()
}

// decodePercents decodes the valid escapes in s and leaves the rest alone.
func decodePercents(s string) string {
	decoded, err := url.PathUnescape(escapeStrayPercents(s))
	if err != nil {
		return s
	}
	return decoded
}

// escapeUserinfo returns s with each byte url.Parse refuses in userinfo
// escaped, so a credential in it still reaches the URL credential checks.
func escapeUserinfo(s string) string {
	user, password, hasPassword := strings.Cut(decodePercents(s), ":")
	if hasPassword {
		return url.UserPassword(user, password).String()
	}
	return url.User(user).String()
}

func validEscape(s string) bool {
	if len(s) < 3 {
		return false
	}
	_, err := hex.DecodeString(s[1:3])
	return err == nil
}
