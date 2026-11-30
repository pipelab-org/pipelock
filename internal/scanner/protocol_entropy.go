// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"math"
	"net/url"
	"regexp"
	"strings"
)

// Protocol-shaped values that trip the URL entropy gate without carrying
// anything the gate exists to stop. Each rule below narrows WHAT is measured;
// none of them skips a value by its parameter name alone.

const (
	// maxNestedURLEntropyDepth bounds how many URL-in-a-query-value layers are
	// scored part by part: an OAuth redirect_uri, plus one http(s) URL in that
	// URI's own query. A deeper value is scored as one string, never skipped,
	// so wrapping a payload in more URL layers cannot move it out of scope.
	maxNestedURLEntropyDepth = 2

	pkceChallengeParam = "code_challenge"
	pkceMethodParam    = "code_challenge_method"
	// pkceMethodS256 is compared case-sensitively. RFC 7636 section 4.3 spells
	// the method S256, and an omitted method means plain, which gets no relief.
	pkceMethodS256 = "S256"
	// pkceS256ChallengeLen is BASE64URL(SHA-256(verifier)) without padding:
	// 32 bytes encode to exactly 43 characters (RFC 7636 section 4.2).
	pkceS256ChallengeLen = 43

	// maxAssetHashSlotLen is the longest trailing build-hash token trimmed from
	// a static asset name before its path segment is scored. Rollup's default
	// hash length is eight: src/utils/hashPlaceholders.ts, DEFAULT_HASH_SIZE.
	maxAssetHashSlotLen = 8

	// pathStructureDelimiters are the RFC 3986 section 3.3 path sub-delims except
	// '+' (a Base64 character), plus ':' and '@'.
	pathStructureDelimiters = "!$&'()*,;=:@"

	// maxPathStructureDelimiters bounds the delimiters, beyond one per UUID,
	// that a segment may have set aside. The value is chosen, not published.
	maxPathStructureDelimiters = 8
)

// assetExtensions are the static asset suffixes whose trailing build-hash
// token is not scored. The match is case-sensitive: build tools emit these in
// lower case, and a segment that does not match keeps the whole-segment score.
var assetExtensions = []string{".js", ".mjs", ".css", ".woff2"}

// releaseVersionRE recognizes a complete SemVer 2.0.0 value. Numeric core and
// prerelease identifiers cannot have leading zeroes; build identifiers can.
// See https://semver.org/ for the version grammar.
var releaseVersionRE = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-((?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$`)

const sourceMapExtension = ".map"

// queryEntropyPair is one decoded query key and value.
type queryEntropyPair struct {
	key   string
	value string
}

// entropyFinding is a part of a query value whose entropy exceeded the gate.
// part is empty when the value was scored as one string.
type entropyFinding struct {
	part    string
	entropy float64
}

// splitQueryEntropyPairs splits a raw query on both '&' and ';', the way
// scanAmbiguousRawQuery reads it, and decodes each key and value once. A
// component that fails to decode is kept raw, so it is still measured.
func splitQueryEntropyPairs(rawQuery string) []queryEntropyPair {
	var pairs []queryEntropyPair
	for _, pair := range strings.FieldsFunc(rawQuery, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		rawKey, rawValue, _ := strings.Cut(pair, "=")
		key, ok := strictQueryEntropyComponent(rawKey)
		if !ok {
			key = rawKey
		}
		value, ok := strictQueryEntropyComponent(rawValue)
		if !ok {
			value = rawValue
		}
		pairs = append(pairs, queryEntropyPair{key: key, value: value})
	}
	return pairs
}

// pkceS256Declared reports whether a query declares the S256 challenge method
// and nothing else: exactly one code_challenge_method value, and it is exactly
// S256, as RFC 7636 requests send. A second value (even another S256), plain,
// a lower-case s256, or an absent method all return false, so the challenge
// keeps its entropy score.
func pkceS256Declared(methods []string) bool {
	return len(methods) == 1 && methods[0] == pkceMethodS256
}

// pkceExemptionApplies reports whether a query may exempt its code_challenge
// from entropy scoring: it declares only S256, and it carries exactly one
// code_challenge value, as RFC 7636 requests do. A second challenge value,
// even one of the accepted shape, turns the exemption off so a query cannot
// carry several unscored hash-sized tokens.
func pkceExemptionApplies(methods, challenges []string) bool {
	return len(challenges) == 1 && pkceS256Declared(methods)
}

// isPKCES256Challenge reports whether one decoded value is an S256 PKCE code
// challenge. The decision is per value, never per key: a second
// code_challenge value that is not exactly 43 unpadded base64url characters
// is scored normally. The residual channel is one hash-sized token per value
// on requests that declare S256, which is what the protocol itself sends.
func isPKCES256Challenge(key, value string, s256 bool) bool {
	if !s256 || key != pkceChallengeParam || len(value) != pkceS256ChallengeLen {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// isAssetHashSlot reports whether token is a whole build-hash slot: 1 to 8
// characters from [A-Za-z0-9_-]. A longer token is never partly trimmed,
// because peeling eight characters off it could leave a stem under the
// length floor and hide the rest.
func isAssetHashSlot(token string) bool {
	if token == "" || len(token) > maxAssetHashSlotLen {
		return false
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// assetEntropySubject returns the part of a path segment the entropy gate
// measures. For a static asset named <stem>.<hash>.<ext>, where <hash> is a
// whole slot of at most eight characters, that is the stem alone. A hyphen
// separator is also accepted for a bounded hexadecimal hash or Rollup's default
// eight-character URL-safe base64 hash. Every other segment, including an asset
// whose name is all hash, is measured whole.
func assetEntropySubject(segment string) string {
	rest := segment
	if trimmed, ok := strings.CutSuffix(rest, sourceMapExtension); ok {
		rest = trimmed
	}
	matched := rest != segment
	for _, ext := range assetExtensions {
		if trimmed, ok := strings.CutSuffix(rest, ext); ok {
			rest = trimmed
			matched = true
			break
		}
	}
	if !matched {
		return segment
	}
	dot := strings.LastIndexByte(rest, '.')
	if dot >= 0 && isAssetHashSlot(rest[dot+1:]) {
		return rest[:dot]
	}
	// Rollup defaults to [name]-[hash].js and URL-safe base64 hashes:
	// https://rollupjs.org/configuration-options/#output-chunkfilenames
	// https://rollupjs.org/configuration-options/#output-hashcharacters
	// Check the fixed-size suffix before the final delimiter: '-' is also
	// part of the hash alphabet, including at the end of the hash.
	separator := len(rest) - maxAssetHashSlotLen - 1
	if separator > 0 && rest[separator] == '-' && isAssetHashSlot(rest[separator+1:]) {
		return rest[:separator]
	}
	hyphen := strings.LastIndexByte(rest, '-')
	if hyphen <= 0 || !isAssetHashSlot(rest[hyphen+1:]) {
		return segment
	}
	for _, c := range rest[hyphen+1:] {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		default:
			return segment
		}
	}
	return rest[:hyphen]
}

// pathSegmentEntropy measures one path segment. It reports the entropy and
// whether it exceeded the gate.
func (s *Scanner) pathSegmentEntropy(segment string) (float64, bool) {
	return s.pathSubjectEntropy(assetEntropySubject(segment))
}

func (s *Scanner) pathSubjectEntropy(subject string) (float64, bool) {
	if len(subject) < s.entropyMinLen {
		return 0, false
	}
	entropy := payloadEntropy(subject)
	return entropy, entropy > s.entropyThreshold
}

// releaseFilenameEntropySubject removes one copy of the preceding release
// version's literal bytes from a filename, including within a longer token.
// The preceding segment must be a complete semantic version, optionally prefixed
// by one lower-case v. Other filename bytes remain scored.
func releaseFilenameEntropySubject(tag, segment string) string {
	version := strings.TrimPrefix(tag, "v")
	if !releaseVersionRE.MatchString(version) {
		return segment
	}
	before, after, found := strings.Cut(segment, tag)
	if !found {
		before, after, found = strings.Cut(segment, version)
	}
	if !found {
		return segment
	}
	return before + after
}

// Package filename grammars are anchored and case-sensitive. Every expression
// captures the version (including the package release) in group 2.
var packageFilenameREs = []*regexp.Regexp{
	// dpkg-name(1): package_version_architecture.package-type. A colon (epoch)
	// never matches, which fails closed.
	// https://man7.org/linux/man-pages/man1/dpkg-name.1.html
	// Debian Policy 5.6.7 and 5.6.12 define package and version characters:
	// https://www.debian.org/doc/debian-policy/ch-controlfields.html
	// Require a digit first (Policy says "should"); a revision follows the
	// last hyphen and is nonempty. Debian Policy 11.1 defers the architecture
	// list to dpkg-architecture -L; every name it lists is lower-case
	// alphanumerics joined by hyphens:
	// https://www.debian.org/doc/debian-policy/ch-customized-programs.html#architecture-specification-strings
	regexp.MustCompile(`^([a-z0-9][a-z0-9+.-]+)_([0-9][A-Za-z0-9.+~]*(?:-[A-Za-z0-9.+~-]*[A-Za-z0-9.+~])?)_([a-z0-9]+(?:-[a-z0-9]+)*)\.(?:deb|udeb)$`),
	// RPM name-version-release.arch.rpm: the greedy name and hyphen-free
	// version/release parse from the right. Name characters follow Fedora:
	// https://docs.fedoraproject.org/en-US/packaging-guidelines/Naming/
	// RPM's default _build_name_fmt defines the filename fields:
	// https://github.com/rpm-software-management/rpm/blob/master/macros.in
	// Version/release characters follow RPM's spec; require alphanumeric
	// starts and an alphanumeric/underscore architecture as a strict subset:
	// https://rpm.org/docs/latest/manual/spec.html
	regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9+._-]*)-([A-Za-z0-9][A-Za-z0-9._+~^]*-[A-Za-z0-9][A-Za-z0-9._+~^]*)\.([A-Za-z0-9_]+)\.rpm$`),
	// Alpine pkgname-pkgver-rpkgrel.apk, with numeric pkgrel and the
	// documented digit/dot/letter/suffix version grammar. Conservatively
	// recognize only lower-case alphanumeric/hyphen package names:
	// https://wiki.alpinelinux.org/wiki/APKBUILD_Reference#pkgname
	// https://wiki.alpinelinux.org/wiki/APKBUILD_Reference#pkgver
	// https://wiki.alpinelinux.org/wiki/APKBUILD_Reference#pkgrel
	regexp.MustCompile(`^([a-z0-9][a-z0-9-]*)-([0-9]+(?:\.[0-9]+)*[a-z]?(?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)[0-9]*)*-r[0-9]+)\.apk$`),
}

const (
	// PEP 427 and PEP 491 define the wheel filename and digit-led build tag.
	// The PyPA binary distribution spec applies PEP 503 name normalization
	// with underscores in place of hyphens, and accepts older dots and capitals.
	wheelDistribution = `[A-Za-z0-9]+(?:[._][A-Za-z0-9]+)*`
	wheelBuild        = `[0-9][A-Za-z0-9._]*`
	// PEP 440 Appendix B canonical version, plus the normalized local label.
	wheelNumber  = `(?:0|[1-9][0-9]*)`
	wheelVersion = `(?:[1-9][0-9]*!)?` + wheelNumber + `(?:\.` + wheelNumber + `)*` +
		`(?:(?:a|b|rc)` + wheelNumber + `)?(?:\.post` + wheelNumber + `)?(?:\.dev` + wheelNumber + `)?` +
		`(?:\+[a-z0-9]+(?:\.[a-z0-9]+)*)?`

	// PEP 425 names the Python implementations and defines version and ABI tags.
	// PyPA packaging/tags.py defines the CPython ABI flags, abi3t, PyPy ABI,
	// and GraalPy forms. GraalPy SOABI normalizes to graalpy_<pyver>_native,
	// or graalpy<graalver>_<pyver>_native when it leads with a GraalPy version.
	// Unknown implementation and ABI names keep their score.
	// https://github.com/pypa/packaging/blob/main/src/packaging/tags.py
	wheelPythonTag = `(?:py|cp|ip|pp|jy|graalpy)[0-9]+(?:_[0-9]+)*`
	wheelABITag    = `none|abi3t?|cp[0-9]+t?d?m?u?|pypy[0-9]+_pp[0-9]+|graalpy(?:[0-9]+)?_[0-9]+_native`

	// PEP 600 defines the legacy manylinux aliases and the numeric libc
	// version slots. PEP 656 uses the same shape for musllinux. Architectures
	// below come from PEP 425, PEP 600, and the PyPA manylinux image list.
	// https://github.com/pypa/manylinux#readme
	wheelX86Arch     = `(?:i686|x86_64)`
	wheelLegacyArch  = `(?:i686|x86_64|aarch64|armv7l|ppc64|ppc64le|s390x)`
	wheelLinuxArch   = `(?:i386|i686|x86_64|aarch64|armv7l|ppc64|ppc64le|s390x|riscv64)`
	wheelPlatformTag = `any|win32|win_amd64|win_arm64|linux_` + wheelLinuxArch +
		`|(?:manylinux|musllinux)_[0-9]+_[0-9]+_` + wheelLinuxArch +
		`|manylinux(?:1|2010)_` + wheelX86Arch + `|manylinux2014_` + wheelLegacyArch +
		// PyPA Platform Compatibility Tags specifies the macOS, Android and
		// iOS tag families. CPython sysconfig publishes the Windows forms.
		// https://packaging.python.org/en/latest/specifications/platform-compatibility-tags/
		`|macosx_[0-9]+_[0-9]+_(?:arm64|i386|ppc|ppc64|x86_64|universal2?|intel|fat|fat3|fat64)` +
		`|android_[1-9][0-9]*_(?:armeabi_v7a|arm64_v8a|x86|x86_64)` +
		`|ios_[1-9][0-9]*_[0-9]+_(?:arm64_iphoneos|arm64_iphonesimulator|x86_64_iphonesimulator)` +
		// packaging's Emscripten platform tag is
		// pyemscripten_<PYEMSCRIPTEN_PLATFORM_VERSION>_wasm32. The sampled
		// versions are underscore-separated numbers, as in pyemscripten_2026_0_wasm32.
		`|pyemscripten_[0-9]+(?:_[0-9]+)*_wasm32`
)

// PEP 425 allows a dot-separated set in each tag field without a count limit.
func wheelTagSet(tag string) string {
	return `(?:` + tag + `)(?:\.(?:` + tag + `))*`
}

var wheelFilenameRE = regexp.MustCompile(`^(` + wheelDistribution + `-` + wheelVersion + `(?:-` + wheelBuild + `)?)-` +
	wheelTagSet(wheelPythonTag) + `-` + wheelTagSet(wheelABITag) + `-` + wheelTagSet(wheelPlatformTag) + `$`)

// wheelFilenameEntropySubject identifies a wheel or PEP 658 metadata suffix.
// It returns a stem only when the complete basename matches the wheel grammar.
// Compatibility tags are publisher-controlled, and a complete stem can still
// pass the existing minimum-length or entropy check.
func wheelFilenameEntropySubject(segment string) (stem string, wheel bool) {
	filename, wheel := strings.CutSuffix(strings.TrimSuffix(segment, ".metadata"), ".whl")
	if !wheel {
		return "", false
	}
	match := wheelFilenameRE.FindStringSubmatchIndex(filename)
	if match == nil {
		return "", true
	}
	return filename[match[2]:match[3]], true
}

// packageFilenameEntropySubjects splits a recognized filename into its version
// and the remaining bytes, preserving both surrounding separators. Each subject
// is scored exactly as its own path segment would be, including the
// minimum-length floor; a package version can contain arbitrary data.
func packageFilenameEntropySubjects(segment string) (remainder, version string, ok bool) {
	for _, re := range packageFilenameREs {
		match := re.FindStringSubmatchIndex(segment)
		if match != nil {
			start, end := match[4], match[5] // Capture group 2.
			return segment[:start] + segment[end:], segment[start:end], true
		}
	}
	return "", "", false
}

// pathEntropy scores every segment. Only the final filename may discount a
// repeated release version from its immediate predecessor, or split a package
// version into a separately scored subject, or score a wheel stem. Earlier
// segments are scored in full.
// The original score is checked first: splitting or deleting text can raise
// Shannon entropy and must never introduce a new block.
func (s *Scanner) pathEntropy(path string) (float64, bool) {
	return s.pathEntropySkipping(path, nil)
}

// isUniformHexUUID reports whether s is a canonical RFC 9562 UUID in one case.
func isUniformHexUUID(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	hasLower, hasUpper := false, false
	for i := 0; i < len(s); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
		case c >= 'a' && c <= 'f':
			hasLower = true
		case c >= 'A' && c <= 'F':
			hasUpper = true
		default:
			return false
		}
	}
	return !hasLower || !hasUpper
}

// pathSegmentStructureAllows reports whether a blocked request-path segment
// passes once URL addressing syntax is accounted for. It never adds a block.
func (s *Scanner) pathSegmentStructureAllows(segment string) bool {
	if !strings.ContainsAny(segment, pathStructureDelimiters) {
		return false
	}
	delimCount := 0
	for i := 0; i < len(segment); i++ {
		if strings.IndexByte(pathStructureDelimiters, segment[i]) >= 0 {
			delimCount++
		}
	}
	parts := strings.FieldsFunc(segment, func(r rune) bool {
		return strings.ContainsRune(pathStructureDelimiters, r)
	})
	var uuids, other []string
	for _, p := range parts {
		if isUniformHexUUID(p) {
			uuids = append(uuids, p)
		} else {
			other = append(other, p)
		}
	}
	joined := strings.Join(other, "")
	extraDelims := delimCount - len(uuids)
	if extraDelims > maxPathStructureDelimiters {
		return false
	}
	for _, u := range uuids {
		if _, blocked := s.pathSubjectEntropy(u); blocked {
			return false
		}
	}
	for _, p := range other {
		if _, blocked := s.pathSegmentEntropy(p); blocked {
			return false
		}
	}
	if len(uuids) == 0 && math.Log2(float64(len(joined))) <= s.entropyThreshold {
		return false
	}
	if len(joined) < s.entropyMinLen {
		return len(uuids) > 0 && len(joined) == 0
	}
	_, blocked := s.pathSegmentEntropy(joined)
	return !blocked
}

// pathEntropySkipping scores path like pathEntropy but leaves out each
// segment skip accepts. Only a segment that would block is offered to skip.
// It deliberately does not account for URL addressing syntax; only
// requestPathEntropy does, for the request URL's own path.
func (s *Scanner) pathEntropySkipping(path string, skip func(segment string) bool) (float64, bool) {
	return s.pathEntropyScore(path, false, skip)
}

// requestPathEntropy scores the request URL's own path. Unlike paths of URLs
// carried inside query values, it accounts for URL addressing syntax.
func (s *Scanner) requestPathEntropy(path string, skip func(segment string) bool) (float64, bool) {
	return s.pathEntropyScore(path, true, skip)
}

func (s *Scanner) pathEntropyScore(path string, structure bool, skip func(segment string) bool) (float64, bool) {
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		entropy, blocked := s.pathSegmentEntropy(segment)
		if blocked && structure && s.pathSegmentStructureAllows(segment) {
			blocked = false
		}
		if blocked && skip != nil && skip(segment) {
			continue
		}
		if !blocked {
			continue
		}
		if i == len(segments)-1 {
			// A .whl suffix whose tags do not match stays on the whole-filename
			// score, then the same release and package discounts as any other name.
			if stem, wheel := wheelFilenameEntropySubject(segment); wheel && stem != "" {
				entropy, blocked = s.pathSubjectEntropy(stem)
			} else {
				if i > 0 {
					subject := releaseFilenameEntropySubject(segments[i-1], segment)
					if subject != segment {
						entropy, blocked = s.pathSegmentEntropy(subject)
					}
				}
				if blocked {
					if remainder, version, ok := packageFilenameEntropySubjects(segment); ok {
						entropy, blocked = s.pathSegmentEntropy(remainder)
						if versionEntropy, versionBlocked := s.pathSegmentEntropy(version); versionBlocked {
							entropy = math.Max(entropy, versionEntropy)
							blocked = true
						}
					}
				}
			}
		}
		if blocked {
			return entropy, true
		}
	}
	return 0, false
}

// parseEntropyNestedURL returns value as a URL whose parts can be scored
// separately. The value is iteratively percent-decoded first, so an extra
// encoding layer cannot lower the entropy of what it carries. Only an http or
// https URL with a host qualifies. Any other scheme, including data: and
// javascript:, keeps its payload in Opaque or Path, so it stays on the
// whole-value check.
func parseEntropyNestedURL(value string) (*url.URL, bool) {
	decoded := IterativeDecode(value)
	if !strings.Contains(decoded, "://") {
		return nil, false
	}
	u, err := url.Parse(decoded)
	if err != nil || u.Opaque != "" || u.Host == "" {
		return nil, false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		return u, true
	default:
		return nil, false
	}
}

// queryValueEntropy scores one decoded query value. A value that is an http(s)
// URL is scored part by part, down to maxNestedURLEntropyDepth URL layers;
// everything else, and anything past that depth, is scored as one string with
// the same gate as before. Nothing is skipped because it looks like a URL.
func (s *Scanner) queryValueEntropy(value string, depth int) (entropyFinding, bool) {
	if len(value) < s.entropyMinLen {
		return entropyFinding{}, false
	}
	if depth < maxNestedURLEntropyDepth {
		if nested, ok := parseEntropyNestedURL(value); ok {
			return s.nestedURLEntropy(nested, depth+1)
		}
	}
	// Free text such as a search query is scored one ASCII-whitespace token
	// at a time: search syntax is punctuation-dense but no single word is
	// random. Splitting alone would let random chunks shorter than the
	// minimum pass, so the value is also scored with ASCII punctuation and
	// whitespace removed: search words stay low (about 4.2 bits) while split
	// random text stays high. Unicode whitespace does not split.
	parts := []string{value}
	if strings.ContainsAny(value, " \t\n\r\v\f") {
		parts = strings.FieldsFunc(value, func(r rune) bool {
			return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\v' || r == '\f'
		})
		joined := asciiAlnumOnly(value)
		scored := joined
		// Too few letters and digits to score on their own: score the whole
		// value as before, so punctuation-heavy text cannot skip the check.
		if len(joined) < s.entropyMinLen {
			scored = value
		}
		if entropy := payloadEntropy(scored); entropy > s.entropyThreshold {
			return entropyFinding{entropy: entropy}, true
		}
	}
	for _, part := range parts {
		if len(part) < s.entropyMinLen {
			continue
		}
		entropy := payloadEntropy(part)
		if shouldSkipQueryValueEntropy(part, entropy, s.entropyThreshold) {
			continue
		}
		if entropy > s.entropyThreshold {
			return entropyFinding{entropy: entropy}, true
		}
	}
	return entropyFinding{}, false
}

// nestedURLEntropy scores every part of a URL carried in a query value: host
// labels, userinfo, path segments, query keys and values, and the fragment.
// Each part gets the same length floor and threshold as the outer URL. In a
// query value the fragment is real bytes on the wire, so it is measured too.
func (s *Scanner) nestedURLEntropy(u *url.URL, depth int) (entropyFinding, bool) {
	over := func(part, text string) (entropyFinding, bool) {
		if len(text) < s.entropyMinLen {
			return entropyFinding{}, false
		}
		if entropy := payloadEntropy(text); entropy > s.entropyThreshold {
			return entropyFinding{part: part, entropy: entropy}, true
		}
		return entropyFinding{}, false
	}
	for _, label := range strings.Split(u.Hostname(), ".") {
		if f, blocked := over("nested URL host label", label); blocked {
			return f, true
		}
	}
	if u.User != nil {
		if f, blocked := over("nested URL userinfo", u.User.Username()); blocked {
			return f, true
		}
		if password, ok := u.User.Password(); ok {
			if f, blocked := over("nested URL userinfo", password); blocked {
				return f, true
			}
		}
	}
	if entropy, blocked := s.pathEntropy(u.Path); blocked {
		return entropyFinding{part: "nested URL path segment", entropy: entropy}, true
	}
	pairs := splitQueryEntropyPairs(u.RawQuery)
	s256 := pkceExemptionApplies(queryEntropyPairValues(pairs, pkceMethodParam), queryEntropyPairValues(pairs, pkceChallengeParam))
	dohMsg, dohQuery := parseDNSQuery(u.RawQuery)
	for _, p := range pairs {
		if len(p.key) >= s.entropyMinLen {
			if entropy := ShannonEntropy(p.key); entropy > s.entropyThreshold {
				return entropyFinding{part: "nested URL query key", entropy: entropy}, true
			}
		}
		if isPKCES256Challenge(p.key, p.value, s256) {
			continue
		}
		if dohQuery && p.key == dnsQueryParam {
			if f, blocked := s.dnsMessageEntropy(dohMsg); blocked {
				return f, true
			}
			continue
		}
		if f, blocked := s.queryValueEntropy(p.value, depth); blocked {
			if f.part == "" {
				f.part = "nested URL query value"
			}
			return f, true
		}
	}
	return over("nested URL fragment", u.Fragment)
}

// queryEntropyPairValues returns every value of key, in order.
func queryEntropyPairValues(pairs []queryEntropyPair, key string) []string {
	var out []string
	for _, p := range pairs {
		if p.key == key {
			out = append(out, p.value)
		}
	}
	return out
}

// queryEntropyParamResult builds the block for a query value finding. The
// reason keeps queryEntropyParamReasonPrefix so remediation and explain still
// match it, and names the parameter by position. A nested part is a
// scanner-generated view name and is included after the position.
func (s *Scanner) queryEntropyParamResult(position int, f entropyFinding) Result {
	return Result{
		Allowed: false,
		Reason:  queryEntropyPositionReason(queryEntropyParamReasonPrefix, position, f.part, f.entropy, s.entropyThreshold),
		Scanner: ScannerEntropy,
		Class:   ClassHeuristicEntropy,
		Score:   math.Min(f.entropy/8.0, 1.0),
	}
}

// asciiAlnumOnly keeps ASCII letters and digits and drops everything else, so
// punctuation and spacing cannot raise or lower a free-text value's score.
func asciiAlnumOnly(value string) string {
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			b.WriteByte(c)
		}
	}
	return b.String()
}
