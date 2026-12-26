// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/configtest"
)

const (
	testAlphabet   = "abcdefghijklmnopqrstuvwxyz"
	testLowEntropy = "aaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testUpperPad   = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	testSecretVal  = "SuperSecretValue123456"
)

type failOnLookupResolver struct {
	t *testing.T
}

func (r failOnLookupResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	r.t.Helper()
	r.t.Fatalf("resolver invoked for IP literal %q", host)
	return nil, nil
}

// testSeedPhrase12 is a known-valid BIP-39 12-word mnemonic (checksum passes).
const testSeedPhrase12 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

func ptrBool(v bool) *bool { return &v }

func TestScan_DocumentedProviderCredentials(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.MaxURLLength = 8192
	cfg.DLP.ScanEnv = false
	s := MustNew(cfg)
	defer s.Close()
	for _, fixture := range documentedProviderCredentials() {
		t.Run(fixture.name, func(t *testing.T) {
			for _, target := range []string{
				"https://api.vendor.example/collect?data=" + url.QueryEscape(fixture.value),
				"https://api.vendor.example/collect/" + url.PathEscape(fixture.value),
			} {
				result := s.Scan(context.Background(), target)
				wantScanner := ScannerDLP
				if config.IsCoreDLPPatternName(fixture.pattern) {
					wantScanner = ScannerCoreDLP
				}
				if result.Allowed || result.Scanner != wantScanner || !strings.Contains(result.Reason, fixture.pattern) {
					t.Fatalf("expected %s DLP refusal, got %+v", fixture.pattern, result)
				}
			}
		})
	}
}

func testConfig() *config.Config {
	cfg := config.Defaults()
	// Use a higher entropy threshold for test predictability
	cfg.FetchProxy.Monitoring.EntropyThreshold = 4.5
	cfg.FetchProxy.Monitoring.MaxURLLength = 200
	// Disable SSRF by default so tests don't depend on DNS resolution.
	// SSRF-specific tests override this.
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	// Disable allowlist by default so tests don't depend on the default
	// domain list. Allowlist-specific tests override this.
	cfg.APIAllowlist = nil
	return cfg
}

func TestScan_AllowsNormalURLs(t *testing.T) {
	s := MustNew(testConfig())

	tests := []string{
		"https://example.com",
		"https://example.com/page",
		"https://example.com/search?q=golang",
		"https://stackoverflow.com/questions/12345/how-to-do-thing",
		"http://docs.python.org/3/library/os.html",
	}

	for _, url := range tests {
		result := s.Scan(context.Background(), url)
		if !result.Allowed {
			t.Errorf("expected %s to be allowed, got blocked: %s", url, result.Reason)
		}
	}
}

func TestScan_BlocksBlocklistedDomains(t *testing.T) {
	s := MustNew(testConfig())

	tests := []struct {
		url    string
		reason string
	}{
		{"https://pastebin.com/raw/abc123", "pastebin.com"},
		{"https://x.pastebin.com/raw/abc123", "sub.pastebin.com"},
		{"https://hastebin.com/something", "hastebin.com"},
		{"https://paste.ee/p/abc", "paste.ee"},
		{"https://transfer.sh/abc/file.txt", "transfer.sh"},
		{"https://file.io/abc123", "file.io"},
	}

	for _, tt := range tests {
		result := s.Scan(context.Background(), tt.url)
		if result.Allowed {
			t.Errorf("expected %s to be blocked (%s)", tt.url, tt.reason)
		}
		if result.Scanner != "blocklist" {
			t.Errorf("expected scanner=blocklist for %s, got %s", tt.url, result.Scanner)
		}
	}
}

func TestScan_BlocksDLPPatterns(t *testing.T) {
	cfg := testConfig()
	// DLP owns the assertion in this test. GitHub's stateless installation
	// tokens are roughly 520 characters, so the generic URL-length guard must
	// not preempt the detector under test.
	cfg.FetchProxy.Monitoring.MaxURLLength = 2048
	s := MustNew(cfg)

	tests := []struct {
		url     string
		pattern string
	}{
		{"https://example.com/api?key=sk-ant-abcdefghijklmnopqrstu", "Anthropic API Key"},
		{"https://example.com/path?token=" + "AKIA" + "IOSFODNN7EXAMPLE", "AWS Access ID"},
		{"https://example.com/path?" + "token=" + "ASIA" + "IOSFODNN7EXAMPLE", "AWS Access ID"},
		{"https://example.com/path/ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijkl", "GitHub Token"},
		{"https://example.com/path/gho_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijkl", "GitHub Token"},
		{"https://example.com/path/ghs_eyJhbGciOiJFUzI1NiJ9." + strings.Repeat("A", 240) + "." + strings.Repeat("B", 220) + "-_", "GitHub Token"},
		{"https://example.com/api?k=fw_" + "aBcDeFgHiJkLmNoPqRsTuV", "Fireworks API Key"},
		{"https://example.com/api?k=GOCSPX-" + "aBcDeFgHiJkLmNoPqRsTuVwXyZaB", "Google OAuth Client Secret"},
		{"https://example.com/api?k=AIza" + "SyA1234567890abcdefghijklmnopqrstuv", "Google API Key"},
		{"https://example.com/api?k=xapp-" + "1-A0B1C2D3E4-5678901234-abcdef0123456789", "Slack App Token"},
		{"https://example.com/api?jwt=" + "eyJhbGciOiJIUzI1NiIs" + "InR5cCI6IkpXVCJ9.eyJz" + "dWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "JWT Token"},
		// Crypto private keys - valid Base58Check WIF test vectors (Bitcoin wiki).
		// Uncompressed (5-prefix, 51 chars) and compressed (K-prefix, 52 chars).
		{"https://example.com/api?key=" + "5HueCGU8rMjx" + "EXxiPuD5BDku4MkFqe" + "Zyd4dZ1jvhTVqvbTLvyTJ", "Bitcoin WIF Private Key"},
		{"https://example.com/api?key=" + "KwdMAjGmer" + "Yanjeui5SHS7Jkmp" + "ZvVipYvB2LJGU1ZxJwYvP98617", "Bitcoin WIF Private Key"},
		{"https://example.com/api?key=" + syntheticBIP32ExtendedKey(0x0488ADE4, 0x00, 0x11), "Extended Private Key"},
		{"https://example.com/api?key=" + syntheticBIP32ExtendedKey(0x049D7878, 0x00, 0x22), "Extended Private Key"},
		{"https://example.com/api?key=" + syntheticBIP32ExtendedKey(0x04B2430C, 0x00, 0x33), "Extended Private Key"},
		{"https://example.com/api?key=" + syntheticBIP32ExtendedKey(0x04358394, 0x00, 0x44), "Extended Private Key"},
		{"https://example.com/api?key=0x" + strings.Repeat("ab", 32), "Ethereum Private Key"},
	}

	for _, tt := range tests {
		result := s.Scan(context.Background(), tt.url)
		if result.Allowed {
			t.Errorf("expected %s to be blocked (DLP: %s)", tt.url, tt.pattern)
		}
		if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
			t.Errorf("expected scanner dlp or core_dlp for %s, got %s", tt.url, result.Scanner)
		}
	}
}

// TestScan_DLPFalsePositiveRegression guards against DLP patterns matching
// benign URL content. Each entry should remain allowed (not blocked by DLP).
func TestScan_DLPFalsePositiveRegression(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.EntropyThreshold = 0 // disable entropy so only DLP is tested
	cfg.FetchProxy.Monitoring.MaxURLLength = 4096
	s := MustNew(cfg)

	tests := []struct {
		name string
		url  string
	}{
		// AWS-like prefixes in benign contexts
		{"ASIA in region slug", "https://example.com/regions/asia-pacific-southeast"},
		{"AIDA in product name", "https://example.com/products/aida-assistant"},
		{"ASIA contiguous uppercase (non-secret)", "https://example.com/reports/ASIA2025REPORT1234"},
		// JWT-like dotted identifiers
		{"version triple", "https://example.com/api/v2.1.0/resource"},
		{"dotted package name", "https://registry.npmjs.org/@scope/pkg/1.2.3"},
		// Google OAuth ID-like numeric prefix
		{"short numeric param", "https://example.com/api?id=12345-abcdef"},
		// Fireworks prefix in config key
		{"fw_ config param", "https://example.com/api?fw_version=2"},
		{"Fireworks old broad 24-char shape", "https://example.com/api?k=fw_" + strings.Repeat("A", 24)},
		{"Hugging Face old broad 25-char shape", "https://example.com/api?k=hf_" + strings.Repeat("A", 25)},
		{"Databricks non-hex old broad shape", "https://example.com/api?k=dapi" + strings.Repeat("z", 32)},
		{"Replicate old broad 25-char shape", "https://example.com/api?k=r8_" + strings.Repeat("A", 25)},
		{"Replicate non-hex 40-char shape", "https://example.com/api?k=r8_" + strings.Repeat("g", 40)},
		{"Together prefix with short suffix", "https://example.com/api?k=" + "tgp_" + "v1_" + strings.Repeat("a", 39)},
		{"Vault old 23-char shape", "https://example.com/api?k=hvs." + strings.Repeat("a", 23)},
		{"Vercel token followed by underscore suffix", "https://example.com/api?k=vcp_" + strings.Repeat("a", 24) + "_payload"},
		{"Supabase old broad short shape", "https://example.com/api?k=sb_secret_" + strings.Repeat("a", 24)},
		{"Supabase key followed by underscore suffix", "https://example.com/api?k=sb_secret_" + strings.Repeat("a", 22) + "_" + strings.Repeat("b", 8) + "_payload"},
		{"PyPI old broad short shape", "https://example.com/api?k=pypi-" + "aB3_-cD4_-eF5_-gH6i"},
		{"Linear token followed by underscore suffix", "https://example.com/api?k=lin_api_" + strings.Repeat("a", 40) + "_payload"},
		{"Notion token followed by underscore suffix", "https://example.com/api?k=ntn_" + strings.Repeat("a", 40) + "_payload"},
		{"Sentry token followed by underscore suffix", "https://example.com/api?k=sntrys_" + strings.Repeat("a", 40) + "_payload"},
		// Ordinary URLs carrying the separators the strip rules were widened
		// to remove. Widening the rules is what closes the split-credential
		// bypasses; these prove it did not also start reconstructing secrets
		// out of benign punctuation. The positive table has each of these
		// separators splitting a real credential, and nothing paired it with
		// the benign case until now.
		{"comma-separated list values", "https://example.com/r?cols=id,name,email,created_at,status"},
		{"semicolon-separated cookie-style pairs", "https://example.com/api?opts=a=1;b=2;c=3;d=4;e=5"},
		{"pipe-separated filter", "https://example.com/search?f=red|green|blue|yellow|purple"},
		{"colon-separated timestamps", "https://example.com/logs?t=12:34:56&u=01:02:03&v=23:59:59"},
		{"exclamations in a message", "https://example.com/post?body=wow!really!great!news!today"},
		{"mixed punctuation in prose", "https://example.com/q?text=one,two;three|four:five!six"},
		// GOCSPX too short
		{"GOCSPX short value", "https://example.com/api?code=GOCSPX-short"},
		// Slack xapp too short / wrong format
		{"xapp bare prefix", "https://example.com/api?v=xapp-incomplete"},
		// Google API key suffix too short
		{"AIza with 34 chars", "https://example.com/api?k=AIza" + "SyA1234567890abcdefghijklmnopqrstu"},
		// Crypto pattern false positives
		{"SHA-256 hash without 0x", "https://example.com/verify?hash=" + strings.Repeat("ab", 32)},
		{"short base58 not WIF", "https://example.com/api?id=5" + strings.Repeat("H", 30)},
		// Correct-length base58 string with invalid checksum - WIF validator rejects.
		{"invalid checksum WIF-length base58", "https://example.com/api?key=5" + strings.Repeat("H", 50)},
		{"xpub not xprv", "https://example.com/api?key=xpub" + strings.Repeat("A", 107)},
		// Seed phrase FP: normal hostname labels and path segments must not trigger.
		{"normal hostname with dots", "https://api.example.com/data?q=hello"},
		{"deep path segments", "https://example.com/api/v2/users/search/results/page/1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.Scan(context.Background(), tt.url)
			if !result.Allowed {
				t.Errorf("expected %s to be allowed (FP regression), got blocked: scanner=%s reason=%s",
					tt.url, result.Scanner, result.Reason)
			}
		})
	}
}

func TestScan_BlocksHighEntropySegments(t *testing.T) {
	s := MustNew(testConfig())

	// Random base64-like string (high entropy, >20 chars)
	highEntropy := "https://example.com/data/aB3xK9mQ7pR2wE5tY8uI0oL4hG6fD1sZ"
	result := s.Scan(context.Background(), highEntropy)
	if result.Allowed {
		t.Error("expected high-entropy URL to be blocked")
	}
	if result.Scanner != ScannerEntropy {
		t.Errorf("expected scanner=entropy, got %s", result.Scanner)
	}
	if !result.IsEntropyOnly() {
		t.Fatal("path entropy must carry the heuristic classification")
	}
}

func TestScan_AllowsLowEntropySegments(t *testing.T) {
	s := MustNew(testConfig())

	// Normal text path (low entropy)
	normalURL := "https://example.com/articles/how-to-write-golang-tests"
	result := s.Scan(context.Background(), normalURL)
	if !result.Allowed {
		t.Errorf("expected normal URL to be allowed, got blocked: %s", result.Reason)
	}
}

func TestScan_BlocksLongURLs(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.MaxURLLength = 100
	cfg.FetchProxy.Monitoring.EntropyThreshold = 0 // disable entropy so length check is hit
	s := MustNew(cfg)

	// Build a long URL with valid, low-entropy characters
	padding := ""
	for i := 0; i < 200; i++ {
		padding += "a"
	}
	longURL := "https://example.com/" + padding
	result := s.Scan(context.Background(), longURL)
	if result.Allowed {
		t.Error("expected long URL to be blocked")
	}
	if result.Scanner != "length" {
		t.Errorf("expected scanner=length, got %s", result.Scanner)
	}
}

func TestScan_BlocksNonHTTPSchemes(t *testing.T) {
	s := MustNew(testConfig())

	tests := []string{
		"ftp://example.com/file",
		"file:///etc/passwd",
		"gopher://evil.com",
		"javascript:alert(1)",
	}

	for _, url := range tests {
		result := s.Scan(context.Background(), url)
		if result.Allowed {
			t.Errorf("expected %s to be blocked (non-http scheme)", url)
		}
		if result.Scanner != "scheme" {
			t.Errorf("expected scanner=scheme for %s, got %s", url, result.Scanner)
		}
	}
}

func TestScan_InvalidURL(t *testing.T) {
	s := MustNew(testConfig())

	result := s.Scan(context.Background(), "://not-a-url")
	if result.Allowed {
		t.Error("expected invalid URL to be blocked")
	}
}

func TestScan_BlocksSSRF_Loopback(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = []string{"127.0.0.0/8", "10.0.0.0/8", "::1/128"}
	cfg.SSRF.IPAllowlist = nil // clear test default; SSRF tests need real blocking
	s := MustNew(cfg)

	tests := []string{
		"http://127.0.0.1/admin",
		"http://localhost/admin",
	}

	for _, url := range tests {
		result := s.Scan(context.Background(), url)
		if result.Allowed {
			t.Errorf("expected %s to be blocked (SSRF)", url)
		}
		if result.Scanner != ScannerSSRF {
			t.Errorf("expected scanner=ssrf for %s, got %s", url, result.Scanner)
		}
	}
}

func TestScan_BlocksSSRF_IPv6ZoneID(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = []string{"::1/128", "fe80::/10", "fc00::/7"}
	cfg.SSRF.IPAllowlist = nil // clear test default; SSRF tests need real blocking
	s := MustNew(cfg)

	tests := []struct {
		name string
		url  string
	}{
		{"loopback with zone ID", "http://[::1%25eth0]/"},
		{"link-local with zone ID", "http://[fe80::1%25eth0]/"},
		{"ULA with zone ID", "http://[fc00::1%25eth0]/"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.Scan(context.Background(), tt.url)
			if result.Allowed {
				t.Errorf("expected %s to be blocked (SSRF zone ID bypass)", tt.url)
			}
			if result.Scanner != ScannerSSRF {
				t.Errorf("expected scanner=ssrf for %s, got %s", tt.url, result.Scanner)
			}
		})
	}
}

func TestScan_BlocksSSRF_Multicast(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = []string{"224.0.0.0/4", "ff00::/8"}
	cfg.SSRF.IPAllowlist = nil // clear test default; SSRF tests need real blocking
	s := MustNew(cfg)

	tests := []struct {
		name string
		url  string
	}{
		{"IPv4 multicast", "http://224.0.0.1/"},
		{"IPv6 multicast", "http://[ff02::1]/"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.Scan(context.Background(), tt.url)
			if result.Allowed {
				t.Errorf("expected %s to be blocked (multicast SSRF)", tt.url)
			}
			if result.Scanner != ScannerSSRF {
				t.Errorf("expected scanner=ssrf for %s, got %s", tt.url, result.Scanner)
			}
		})
	}
}

func TestParseIPLiteralAlternativeGrammar(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		expect string // empty = nil
	}{
		// Hex full address
		{"hex loopback", "0x7f000001", "127.0.0.1"},
		{"hex loopback upper", "0X7F000001", "127.0.0.1"},
		{"hex private 10.0.0.1", "0x0a000001", "10.0.0.1"},
		{"hex 192.168.0.1", "0xc0a80001", "192.168.0.1"},
		{"hex 169.254.169.254", "0xa9fea9fe", "169.254.169.254"},

		// Octal dotted
		{"octal loopback", "0177.0.0.1", "127.0.0.1"},
		{"octal 10.0.0.1", "012.0.0.1", "10.0.0.1"},
		{"octal 192.168.1.1", "0300.0250.01.01", "192.168.1.1"},

		// Hex dotted
		{"hex dotted loopback", "0x7f.0.0.1", "127.0.0.1"},
		{"hex dotted 10.10.0.1", "0x0a.0x0a.0.1", "10.10.0.1"},

		// Legacy two- and three-component inet_aton forms
		{"two component decimal loopback", "127.1", "127.0.0.1"},
		{"three component decimal loopback", "127.0.1", "127.0.0.1"},
		{"two component octal loopback", "0177.1", "127.0.0.1"},
		{"two component hex loopback", "0x7f.1", "127.0.0.1"},
		{"two component uppercase hex loopback", "0X7F.0X1", "127.0.0.1"},
		{"two component large tail", "127.65530", "127.0.255.250"},
		{"three component mixed radix", "0177.0x0.01", "127.0.0.1"},
		{"two component maximum tail", "127.16777215", "127.255.255.255"},
		{"three component maximum tail", "127.0.65535", "127.0.255.255"},
		{"two component public", "8.8", "8.0.0.8"},
		{"three component public", "8.8.8", "8.8.0.8"},

		// Decimal integer
		{"decimal loopback", "2130706433", "127.0.0.1"},
		{"decimal 10.0.0.1", "167772161", "10.0.0.1"},

		// Octal full integer
		{"octal full loopback", "017700000001", "127.0.0.1"},

		// Non-IP inputs → nil
		{"standard decimal dotted", "127.0.0.1", "127.0.0.1"},
		{"hostname", "example.com", ""},
		{"empty", "", ""},
		{"too many octets", "0x7f.0.0.0.1", ""},
		{"octet overflow", "0x7f.0.0.256", ""},
		{"two component head overflow", "256.1", ""},
		{"two component tail overflow", "127.16777216", ""},
		{"three component middle overflow", "127.256.1", ""},
		{"three component tail overflow", "127.0.65536", ""},
		{"empty component", "127..1", ""},
		{"leading sign", "+127.1", ""},
		{"trailing junk", "127.1x", ""},
		{"invalid octal", "08.1", ""},
		{"hex prefix without digits", "127.0x", ""},
		{"hex tail overflow", "127.0x1000000", ""},
		{"octal tail overflow", "127.0100000000", ""},
		{"underscore separator", "127.1_0", ""},
		{"four component underscore separator", "127.0.0.1_0", ""},
		{"binary full integer", "0b11111111111111111111111111111111", ""},
		{"explicit octal full integer", "0o17777777777", ""},
		{"unicode digit", "127.１", ""},
		{"numeric-looking hostname", "127.1.vendor.example", ""},
		{"negative", "-1", ""},
		{"overflow 32bit", "4294967296", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ip := ParseIPLiteral(tt.input)
			if tt.expect == "" {
				if ip != nil {
					t.Errorf("expected nil for %q, got %s", tt.input, ip)
				}
				return
			}
			if ip == nil {
				t.Fatalf("expected %s for %q, got nil", tt.expect, tt.input)
			}
			if ip.String() != tt.expect {
				t.Errorf("expected %s for %q, got %s", tt.expect, tt.input, ip)
			}
		})
	}
}

func TestParseIPLiteralCanonicalizesStandardAlternativeAndZones(t *testing.T) {
	tests := []struct {
		name string
		host string
		want string
		v4   bool
	}{
		{name: "hostname", host: "api.vendor.example"},
		{name: "hostname with percent", host: "api%zone.vendor.example"},
		{name: "standard IPv4", host: "8.8.8.8", want: "8.8.8.8", v4: true},
		{name: "hex IPv4", host: "0x08080808", want: "8.8.8.8", v4: true},
		{name: "uppercase hex IPv4", host: "0X08080808", want: "8.8.8.8", v4: true},
		{name: "dotted hex IPv4", host: "0x08.0x08.0x08.0x08", want: "8.8.8.8", v4: true},
		{name: "dotted octal IPv4", host: "010.010.010.010", want: "8.8.8.8", v4: true},
		{name: "mixed radix IPv4", host: "0X08.010.8.0x08", want: "8.8.8.8", v4: true},
		{name: "two component IPv4", host: "8.8", want: "8.0.0.8", v4: true},
		{name: "three component IPv4", host: "8.8.8", want: "8.8.0.8", v4: true},
		{name: "full octal IPv4", host: "01002004010", want: "8.8.8.8", v4: true},
		{name: "decimal IPv4", host: "134744072", want: "8.8.8.8", v4: true},
		{name: "surrounding whitespace", host: " 8.8.8.8 ", want: "8.8.8.8", v4: true},
		{name: "trailing DNS root", host: "8.8.8.8.", want: "8.8.8.8", v4: true},
		{name: "double trailing DNS root", host: "8.8.8.8.."},
		{name: "four component underscore separator", host: "127.0.0.1_0"},
		{name: "binary full integer", host: "0b11111111111111111111111111111111"},
		{name: "explicit octal full integer", host: "0o17777777777"},
		{name: "IPv4 bogus zone fails closed", host: "10.0.0.1%x", want: "10.0.0.1", v4: true},
		{name: "IPv6 zone", host: "fe80::1%eth0", want: "fe80::1"},
		{name: "IPv4-mapped IPv6", host: "::ffff:8.8.8.8", want: "8.8.8.8", v4: true},
		{name: "uppercase IPv4-mapped IPv6", host: "::FFFF:8.8.8.8", want: "8.8.8.8", v4: true},
		{name: "bracketed IPv6", host: "[2001:db8::1]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ParseIPLiteral(tt.host)
			if tt.want == "" {
				if got != nil {
					t.Fatalf("ParseIPLiteral(%q) = %s, want nil", tt.host, got)
				}
				return
			}
			if got == nil || got.String() != tt.want {
				t.Fatalf("ParseIPLiteral(%q) = %v, want %s", tt.host, got, tt.want)
			}
			if tt.v4 && len(got) != net.IPv4len {
				t.Fatalf("ParseIPLiteral(%q) length = %d, want canonical IPv4 length %d", tt.host, len(got), net.IPv4len)
			}
		})
	}
}

func TestScan_BlocksSSRF_HexOctalIP(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = []string{"127.0.0.0/8", "10.0.0.0/8", "169.254.0.0/16", "192.168.0.0/16"}
	cfg.SSRF.IPAllowlist = nil // clear test default; SSRF tests need real blocking
	s := MustNew(cfg)

	tests := []struct {
		name        string
		url         string
		wantScanner string
	}{
		{"hex full loopback", "http://0x7f000001/admin", ScannerSSRF},
		{"hex upper loopback", "http://0X7F000001/admin", ScannerSSRF},
		{"octal loopback", "http://0177.0.0.1/admin", ScannerSSRF},
		{"decimal integer loopback", "http://2130706433/admin", ScannerSSRF},
		{"hex dotted loopback", "http://0x7f.0.0.1/admin", ScannerSSRF},
		{"two component loopback", "http://127.1/admin", ScannerSSRF},
		{"three component loopback", "http://127.0.1/admin", ScannerSSRF},
		{"octal two component loopback", "http://0177.1/admin", ScannerSSRF},
		{"hex two component loopback", "http://0x7f.1/admin", ScannerSSRF},
		{"two component large tail loopback", "http://127.65530/admin", ScannerSSRF},
		{"mixed radix three component loopback", "http://0177.0x0.01/admin", ScannerSSRF},
		{"hex two component metadata endpoint", "http://0xa9.0xfea9fe/latest/meta-data/", ScannerSSRFMetadata},
		// 0xa9fea9fe == 169.254.169.254 (AWS / Azure / GCP IMDS): should be
		// classified as the dedicated metadata subtype, not generic SSRF.
		{"hex metadata endpoint", "http://0xa9fea9fe/latest/meta-data/", ScannerSSRFMetadata},
		{"octal 10.x private", "http://012.0.0.1/", ScannerSSRF},
		{"hex 192.168", "http://0xc0a80001/", ScannerSSRF},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s.resolver = failOnLookupResolver{t: t}
			result := s.Scan(context.Background(), tt.url)
			if result.Allowed {
				t.Errorf("expected %s to be blocked (SSRF hex/octal bypass)", tt.url)
			}
			if result.Scanner != tt.wantScanner {
				t.Errorf("expected scanner=%s for %s, got %s", tt.wantScanner, tt.url, result.Scanner)
			}
		})
	}
}

func TestScan_LiteralPolicyDoesNotUseResolver(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = []string{"127.0.0.0/8", "10.0.0.0/8"}
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8"}
	s := MustNew(cfg)

	for _, tt := range []struct {
		name   string
		rawURL string
	}{
		{name: "public literal", rawURL: "http://0x08080808/"},
		{name: "IP-allowlisted private literal", rawURL: "http://0177.1/"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s.resolver = failOnLookupResolver{t: t}
			result := s.Scan(context.Background(), tt.rawURL)
			if !result.Allowed {
				t.Errorf("expected literal %s to be allowed without DNS, got blocked: %s", tt.rawURL, result.Reason)
			}
		})
	}
}

func TestScan_BlocklistBlocksAltIPNotation(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = nil // disable SSRF - we're testing blocklist, not SSRF
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	cfg.FetchProxy.Monitoring.Blocklist = []string{"127.0.0.1"}
	s := MustNew(cfg)

	tests := []struct {
		name string
		url  string
	}{
		{"hex packed", "http://0x7f000001/admin"},
		{"octal dotted", "http://0177.0.0.1/admin"},
		{"decimal integer", "http://2130706433/admin"},
		{"hex dotted", "http://0x7f.0.0.1/admin"},
		{"standard dotted", "http://127.0.0.1/admin"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := s.Scan(context.Background(), tt.url)
			if r.Allowed {
				t.Errorf("expected blocklist to block %s", tt.url)
			}
			if r.Scanner != ScannerBlocklist {
				t.Errorf("expected scanner=blocklist for %s, got %s", tt.url, r.Scanner)
			}
		})
	}
}

func TestScan_AllowlistWithAltIPNotation(t *testing.T) {
	cfg := testConfig()
	// Enable SSRF so the main checkSSRF handles resolution (core literal
	// check only fires when internalCIDRs is nil, and would block all
	// private IPs unconditionally). IP allowlist bypasses the SSRF block.
	cfg.Internal = []string{"10.0.0.0/8"}
	cfg.SSRF.IPAllowlist = []string{"10.0.0.1/32"}
	cfg.Mode = config.ModeStrict
	cfg.APIAllowlist = []string{"10.0.0.1"}
	s := MustNew(cfg)

	tests := []struct {
		name    string
		url     string
		allowed bool
	}{
		{"hex packed allowed", "http://0x0a000001/api", true},
		{"octal dotted allowed", "http://012.0.0.1/api", true},
		{"standard allowed", "http://10.0.0.1/api", true},
		{"hex packed denied", "http://0x0a000002/api", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := s.Scan(context.Background(), tt.url)
			if r.Allowed != tt.allowed {
				t.Errorf("%s: expected allowed=%v, got allowed=%v (reason=%s)", tt.url, tt.allowed, r.Allowed, r.Reason)
			}
		})
	}
}

func TestScan_EntropySkipsShortSegments(t *testing.T) {
	s := MustNew(testConfig())

	// Short high-entropy segment (<20 chars) should be allowed
	shortEntropy := "https://example.com/aB3xK9mQ7"
	result := s.Scan(context.Background(), shortEntropy)
	if !result.Allowed {
		t.Errorf("expected short segment to be allowed, got blocked: %s", result.Reason)
	}
}

func TestScan_DLPChecksQueryValues(t *testing.T) {
	s := MustNew(testConfig())

	// AWS key in query parameter value
	url := "https://api.example.com/data?access_key=AKIAIOSFODNN7EXAMPLE" //nolint:gosec // G101: test fake key
	result := s.Scan(context.Background(), url)
	if result.Allowed {
		t.Error("expected DLP to catch AWS key in query value")
	}
}

func TestScan_DisabledEntropy(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.EntropyThreshold = 0 // disabled
	s := MustNew(cfg)

	highEntropy := "https://example.com/data/aB3xK9mQ7pR2wE5tY8uI0oL4hG6fD1sZ"
	result := s.Scan(context.Background(), highEntropy)
	if !result.Allowed {
		t.Error("expected entropy check to be disabled")
	}
}

func TestScan_DisabledURLLength(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.MaxURLLength = 0     // disabled
	cfg.FetchProxy.Monitoring.EntropyThreshold = 0 // also disable entropy
	s := MustNew(cfg)

	padding := ""
	for i := 0; i < 5000; i++ {
		padding += "a"
	}
	longURL := "https://example.com/" + padding
	result := s.Scan(context.Background(), longURL)
	if !result.Allowed {
		t.Errorf("expected URL length check to be disabled, got blocked by %s: %s", result.Scanner, result.Reason)
	}
}

// --- Shannon Entropy Tests ---

func TestShannonEntropy_EmptyString(t *testing.T) {
	if e := ShannonEntropy(""); e != 0 {
		t.Errorf("expected 0 entropy for empty string, got %f", e)
	}
}

func TestShannonEntropy_SingleChar(t *testing.T) {
	if e := ShannonEntropy("aaaa"); e != 0 {
		t.Errorf("expected 0 entropy for repeated char, got %f", e)
	}
}

func TestShannonEntropy_TwoChars(t *testing.T) {
	// "ab" repeated should have entropy of 1.0 bit
	e := ShannonEntropy("abababab")
	if e < 0.99 || e > 1.01 {
		t.Errorf("expected ~1.0 entropy for 'abababab', got %f", e)
	}
}

func TestShannonEntropy_HighEntropy(t *testing.T) {
	// Random-looking string should have high entropy
	e := ShannonEntropy("aB3xK9mQ7pR2wE5tY8uI0oL4hG6fD1sZ")
	if e < 4.0 {
		t.Errorf("expected high entropy for random-looking string, got %f", e)
	}
}

func TestShannonEntropy_EnglishText(t *testing.T) {
	// English text should have moderate entropy (~3.5-4.5)
	e := ShannonEntropy("this-is-a-normal-url-path-segment")
	if e > 4.0 {
		t.Errorf("expected moderate entropy for English text, got %f", e)
	}
}

// --- Domain Matching Tests ---

func TestMatchDomain_ExactMatch(t *testing.T) {
	if !MatchDomain("example.com", "example.com") {
		t.Error("expected exact match")
	}
}

func TestMatchDomain_CaseInsensitive(t *testing.T) {
	if !MatchDomain("Example.COM", "example.com") {
		t.Error("expected case-insensitive match")
	}
}

func TestMatchDomain_WildcardSubdomain(t *testing.T) {
	if !MatchDomain("sub.example.com", "*.example.com") {
		t.Error("expected wildcard to match subdomain")
	}
}

func TestMatchDomain_WildcardMatchesBase(t *testing.T) {
	// *.example.com should also match example.com itself
	if !MatchDomain("example.com", "*.example.com") {
		t.Error("expected wildcard to match base domain")
	}
}

func TestMatchDomain_WildcardMultiLevel(t *testing.T) {
	if !MatchDomain("a.b.example.com", "*.example.com") {
		t.Error("expected wildcard to match multi-level subdomain")
	}
}

func TestMatchDomain_NoMatch(t *testing.T) {
	if MatchDomain("other.com", "example.com") {
		t.Error("expected no match for different domain")
	}
}

func TestMatchDomain_WildcardNoMatch(t *testing.T) {
	if MatchDomain("other.com", "*.example.com") {
		t.Error("expected no match for different domain with wildcard")
	}
}

func TestMatchDomain_PartialNoMatch(t *testing.T) {
	// "notexample.com" should NOT match "*.example.com"
	if MatchDomain("notexample.com", "*.example.com") {
		t.Error("expected no match for partial domain suffix")
	}
}

func TestMatchDomain_TrailingDots(t *testing.T) {
	// DNS FQDNs can have trailing dots - these should still match
	tests := []struct {
		hostname, pattern string
		expected          bool
	}{
		{"example.com.", "example.com", true},
		{"example.com", "example.com.", true},
		{"example.com.", "example.com.", true},
		{"sub.example.com.", "*.example.com", true},
		{"sub.example.com", "*.example.com.", true},
	}
	for _, tt := range tests {
		got := MatchDomain(tt.hostname, tt.pattern)
		if got != tt.expected {
			t.Errorf("MatchDomain(%q, %q) = %v, want %v", tt.hostname, tt.pattern, got, tt.expected)
		}
	}
}

func TestMatchDomain_EmptyHostname(t *testing.T) {
	if MatchDomain("", "example.com") {
		t.Error("empty hostname should not match")
	}
	if MatchDomain("", "*.example.com") {
		t.Error("empty hostname should not match wildcard")
	}
}

func TestShannonEntropy_Unicode(t *testing.T) {
	// Unicode strings with many distinct codepoints should have high entropy
	e := ShannonEntropy("こんにちは世界テスト日本語文字列")
	if e < 3.0 {
		t.Errorf("expected high entropy for Unicode string, got %f", e)
	}
}

func TestScan_EntropyScoreClamped(t *testing.T) {
	cfg := testConfig()
	// Set a very low threshold so the entropy check fires easily
	cfg.FetchProxy.Monitoring.EntropyThreshold = 1.0
	s := MustNew(cfg)

	// This string has high entropy - score should never exceed 1.0
	result := s.Scan(context.Background(), "https://example.com/data/aB3xK9mQ7pR2wE5tY8uI0oL4hG6fD1sZ")
	if result.Allowed {
		t.Fatal("expected to be blocked by entropy")
	}
	if result.Score > 1.0 {
		t.Errorf("entropy score %f exceeds 1.0", result.Score)
	}
}

func TestScan_EntropyScoreClampedQueryParam(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.EntropyThreshold = 1.0
	s := MustNew(cfg)

	result := s.Scan(context.Background(), "https://example.com/page?data=aB3xK9mQ7pR2wE5tY8uI0oL4hG6fD1sZ")
	if result.Allowed {
		t.Fatal("expected to be blocked by entropy")
	}
	if result.Score > 1.0 {
		t.Errorf("entropy score %f exceeds 1.0 for query param", result.Score)
	}
}

func TestScan_SSRFDisabledWhenNilCIDRs(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = nil // no exemptions - test core SSRF blocking
	s := MustNew(cfg)

	// With nil CIDRs, DNS-based SSRF is disabled. However, core SSRF
	// literal check still blocks private IP literals as an immutable
	// safety floor (same as core DLP and core response scanning).
	t.Run("private_ip_blocked_by_core", func(t *testing.T) {
		result := s.Scan(context.Background(), "http://127.0.0.1/test")
		if result.Allowed {
			t.Error("expected 127.0.0.1 blocked by core SSRF even with nil CIDRs")
		}
		if result.Scanner != ScannerCoreSSRF {
			t.Errorf("expected scanner=%s, got %s", ScannerCoreSSRF, result.Scanner)
		}
	})

	// Private IPs can be exempted via ip_allowlist.
	t.Run("private_ip_allowed_via_allowlist", func(t *testing.T) {
		cfg2 := testConfig()
		cfg2.Internal = nil
		cfg2.SSRF.IPAllowlist = []string{"127.0.0.0/8"}
		s2 := MustNew(cfg2)
		defer s2.Close()
		result := s2.Scan(context.Background(), "http://127.0.0.1/test")
		if !result.Allowed {
			t.Errorf("expected 127.0.0.1 allowed via ip_allowlist, got blocked: %s", result.Reason)
		}
	})

	// Non-private IPs should still be allowed when SSRF is disabled.
	t.Run("allows_external_ip", func(t *testing.T) {
		result := s.Scan(context.Background(), "http://8.8.8.8/test")
		if !result.Allowed {
			t.Errorf("expected external IP allowed with nil CIDRs, got blocked: %s", result.Reason)
		}
	})
}

func TestScan_TrustedDomains_BypassesSSRF(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = []string{"127.0.0.0/8", "10.0.0.0/8", "::1/128"}
	cfg.SSRF.IPAllowlist = nil // clear test default; SSRF tests need real blocking
	cfg.TrustedDomains = []string{"localhost", "*.internal.corp"}
	s := MustNew(cfg)

	// localhost resolves to 127.0.0.1 (internal) but is trusted - should pass SSRF.
	result := s.Scan(context.Background(), "http://localhost/api/v1/inference")
	if !result.Allowed {
		t.Fatalf("expected trusted domain localhost to bypass SSRF, got blocked: %s", result.Reason)
	}
}

func TestScan_TrustedDomains_DoNotBypassNonOverridableSSRF(t *testing.T) {
	tests := []struct {
		name        string
		resolvedIP  string
		wantScanner string
	}{
		{"ipv4 metadata", "169.254.169.254", ScannerSSRFMetadata},
		{"azure metadata", "168.63.129.16", ScannerSSRFMetadata},
		{"oracle classic metadata", "192.0.0.192", ScannerSSRFMetadata},
		{"ipv6 metadata uppercase", "FD00:EC2:0:0:0:0:0:254", ScannerSSRFMetadata},
		{"ipv4 link-local", "169.254.1.10", ScannerSSRF},
		{"ipv6 link-local with zone", "fe80::1%eth0", ScannerSSRF},
		{"ipv4 multicast", "224.0.0.1", ScannerSSRF},
		{"ipv6 interface-local multicast", "ff01::1", ScannerSSRF},
		{"ipv6 unspecified", "::", ScannerSSRF},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.Internal = []string{"203.0.113.0/24"} // non-nil enables DNS SSRF; core CIDRs are merged.
			cfg.SSRF.IPAllowlist = []string{"169.254.0.0/16", "168.63.129.16/32", "fd00:ec2::254/128", "224.0.0.0/4", "ff00::/8", "::/128"}
			cfg.TrustedDomains = []string{"trusted-metadata.test"}
			cfg.DNS.HostOverrides = map[string][]string{"trusted-metadata.test": {tt.resolvedIP}}
			s := MustNew(cfg)
			defer s.Close()

			result := s.Scan(context.Background(), "http://trusted-metadata.test/latest/meta-data/")
			if result.Allowed {
				t.Fatalf("trusted domain resolving to %s was allowed; non-overridable SSRF target must block", tt.resolvedIP)
			}
			if result.Scanner != tt.wantScanner {
				t.Fatalf("scanner = %s, want %s; reason=%s", result.Scanner, tt.wantScanner, result.Reason)
			}
		})
	}
}

func TestScan_TrustedDomains_NonTrustedStillBlocked(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = []string{"127.0.0.0/8", "10.0.0.0/8"}
	cfg.SSRF.IPAllowlist = nil // clear test default; SSRF tests need real blocking
	cfg.TrustedDomains = []string{"trusted.example.com"}
	s := MustNew(cfg)

	// localhost is NOT in trusted_domains - should still be blocked.
	result := s.Scan(context.Background(), "http://localhost/admin")
	if result.Allowed {
		t.Errorf("expected non-trusted localhost to be blocked by SSRF")
	}
	if result.Scanner != ScannerSSRF {
		t.Errorf("expected scanner=ssrf, got %s", result.Scanner)
	}
}

func TestScan_TrustedDomains_WildcardMatch(t *testing.T) {
	// Verify wildcard matching semantics used by trusted_domains.
	// Direct MatchDomain test avoids DNS dependency on fake hostnames.
	if !MatchDomain("inference.local", "*.local") {
		t.Error("expected *.local to match inference.local")
	}
	if MatchDomain("inference.example.com", "*.local") {
		t.Error("expected *.local NOT to match inference.example.com")
	}
}

func TestScan_TrustedDomains_DLPStillApplies(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = []string{"127.0.0.0/8"}
	cfg.SSRF.IPAllowlist = nil // clear test default; SSRF tests need real blocking
	cfg.TrustedDomains = []string{"localhost"}
	s := MustNew(cfg)

	// Trusted domain bypasses SSRF but DLP still scans the URL.
	// Build fake key at runtime to avoid gosec G101.
	fakeKey := "AKIA" + "IOSFODNN7EXAMPLE"
	result := s.Scan(context.Background(), "http://localhost/api?key="+fakeKey)
	if result.Allowed {
		t.Error("expected DLP to block secret even on trusted domain")
	}
	if result.Scanner == ScannerSSRF {
		t.Error("expected DLP scanner, not SSRF — trusted domain should bypass SSRF")
	}
}

func TestScan_SSRFIPAllowlist_BypassesBlock(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = []string{"127.0.0.0/8"}
	cfg.SSRF.IPAllowlist = nil // clear test default; SSRF tests need real blocking
	// localhost may resolve to both 127.0.0.1 and ::1. Core CIDRs include
	// ::1/128, so the allowlist must cover both IPv4 and IPv6 loopback.
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	s := MustNew(cfg)
	defer s.Close()

	// localhost resolves to 127.0.0.1 (and ::1) - both IP-allowlisted.
	result := s.Scan(context.Background(), "http://localhost/api")
	if !result.Allowed {
		t.Fatalf("expected IP-allowlisted address to bypass SSRF, got blocked: %s", result.Reason)
	}
}

func TestScan_SSRFIPAllowlist_PartialCIDR(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = []string{"10.0.0.0/8", "127.0.0.0/8"}
	cfg.SSRF.IPAllowlist = nil // clear test default; SSRF tests need real blocking
	// localhost resolves to both 127.0.0.1 and ::1. Core CIDRs include
	// ::1/128, so the allowlist must cover both to let localhost through.
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"} // loopback only, not 10.x
	s := MustNew(cfg)
	defer s.Close()

	// localhost (127.0.0.1 + ::1) is allowlisted - passes
	result := s.Scan(context.Background(), "http://localhost/api")
	if !result.Allowed {
		t.Errorf("expected 127.0.0.1 to pass with IP allowlist 127.0.0.1/32, got: %s", result.Reason)
	}

	// 10.x is internal but NOT in IP allowlist - still blocked.
	// Can't test via Scan() (requires DNS), so verify via IsIPAllowlisted directly.
	if s.IsIPAllowlisted(net.ParseIP("10.0.0.1")) {
		t.Error("expected 10.0.0.1 to NOT be IP-allowlisted (only 127.0.0.1/32 is)")
	}
}

func TestScan_SSRFIPAllowlist_DLPStillApplies(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = []string{"127.0.0.0/8"}
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8"}
	s := MustNew(cfg)
	defer s.Close()

	// IP-allowlisted bypasses SSRF but DLP still scans.
	fakeKey := "AKIA" + "IOSFODNN7EXAMPLE"
	result := s.Scan(context.Background(), "http://localhost/api?key="+fakeKey)
	if result.Allowed {
		t.Error("expected DLP to block secret even with IP allowlist")
	}
	if result.Scanner == ScannerSSRF {
		t.Error("expected DLP scanner, not SSRF — IP allowlist should bypass SSRF")
	}
}

func TestScan_SSRFHint_AllowlistedDomain(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = []string{"127.0.0.0/8"}
	cfg.SSRF.IPAllowlist = nil // clear test default; SSRF tests need real blocking
	cfg.APIAllowlist = []string{"localhost"}
	// No trusted_domains, no IP allowlist - SSRF should block with hint.
	s := MustNew(cfg)
	defer s.Close()

	result := s.Scan(context.Background(), "http://localhost/api")
	if result.Allowed {
		t.Fatal("expected SSRF block for non-trusted domain resolving to internal IP")
	}
	if result.Scanner != ScannerSSRF {
		t.Fatalf("expected scanner=ssrf, got %s", result.Scanner)
	}
	if result.Hint == "" {
		t.Fatal("expected non-empty hint for SSRF block on allowlisted domain")
	}
	// The agent-facing hint is terse: it names no config knob and does not echo
	// the host. The operator gets the exact allow-path from explain and audit.
	if result.Hint != protectedAddressAgentReason {
		t.Errorf("allowlisted-domain SSRF hint = %q, want the terse agent reason", result.Hint)
	}
	for _, leak := range []string{"trusted_domains", "ssrf.ip_allowlist", "api_allowlist", "localhost"} {
		if strings.Contains(result.Hint, leak) {
			t.Errorf("agent-facing SSRF hint leaked operator detail %q: %q", leak, result.Hint)
		}
	}
	if result.Class != ClassConfigMismatch {
		t.Errorf("allowlisted internal-IP block should classify as ClassConfigMismatch, got %v", result.Class)
	}
}

func TestScan_SSRFHint_NonAllowlisted_UsesStaticHint(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = []string{"127.0.0.0/8"}
	cfg.SSRF.IPAllowlist = nil // clear test default; SSRF tests need real blocking
	// No APIAllowlist - domain is not allowlisted, so use static SSRF hint.
	s := MustNew(cfg)
	defer s.Close()

	result := s.Scan(context.Background(), "http://localhost/admin")
	if result.Allowed {
		t.Fatal("expected SSRF block")
	}
	if result.Hint == "" {
		t.Fatal("expected static hint for SSRF block")
	}
	// Static hint should mention "private IP" or similar, NOT "trusted_domains".
	if strings.Contains(result.Hint, "trusted_domains") {
		t.Errorf("expected static SSRF hint (not allowlist-specific hint) for non-allowlisted domain, got %q", result.Hint)
	}
}

func TestScan_SSRFHint_RawIPLiteral_PointsToIPAllowlist(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = []string{"127.0.0.0/8"}
	cfg.SSRF.IPAllowlist = nil // clear test default; SSRF tests need real blocking
	cfg.APIAllowlist = []string{"127.0.0.1"}
	s := MustNew(cfg)
	defer s.Close()

	result := s.Scan(context.Background(), "http://127.0.0.1/api")
	if result.Allowed {
		t.Fatal("expected SSRF block for raw IP literal")
	}
	if result.Hint == "" {
		t.Fatal("expected non-empty hint for SSRF block on allowlisted IP literal")
	}
	// The agent-facing hint is terse and names no config knob for the IP literal
	// either; the operator gets ssrf.ip_allowlist from explain and audit.
	if result.Hint != protectedAddressAgentReason {
		t.Errorf("IP-literal SSRF hint = %q, want the terse agent reason", result.Hint)
	}
	for _, leak := range []string{"ssrf.ip_allowlist", "trusted_domains", "api_allowlist"} {
		if strings.Contains(result.Hint, leak) {
			t.Errorf("agent-facing SSRF hint leaked operator detail %q: %q", leak, result.Hint)
		}
	}
	if result.Class != ClassConfigMismatch {
		t.Errorf("allowlisted internal IP-literal block should classify as ClassConfigMismatch, got %v", result.Class)
	}
}

func TestScan_SSRFConfigMismatch_ClassSet(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = []string{"127.0.0.0/8"}
	cfg.SSRF.IPAllowlist = nil // clear test default; SSRF tests need real blocking
	cfg.APIAllowlist = []string{"localhost"}
	s := MustNew(cfg)
	defer s.Close()

	result := s.Scan(context.Background(), "http://localhost/api")
	if result.Allowed {
		t.Fatal("expected SSRF block")
	}
	if !result.IsConfigMismatch() {
		t.Error("expected ClassConfigMismatch for SSRF block on allowlisted domain")
	}
	if result.IsProtective() {
		t.Error("config mismatch should not be classified as protective")
	}
}

func TestScan_SSRFNonAllowlisted_ClassThreat(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = []string{"127.0.0.0/8"}
	cfg.SSRF.IPAllowlist = nil // clear test default; SSRF tests need real blocking
	// No APIAllowlist - should be ClassThreat (zero value).
	s := MustNew(cfg)
	defer s.Close()

	result := s.Scan(context.Background(), "http://localhost/admin")
	if result.Allowed {
		t.Fatal("expected SSRF block")
	}
	if result.IsConfigMismatch() {
		t.Error("non-allowlisted domain should not be ClassConfigMismatch")
	}
	if result.IsProtective() {
		t.Error("SSRF block should not be ClassProtective")
	}
}

func TestIsIPAllowlisted(t *testing.T) {
	cfg := testConfig()
	cfg.SSRF.IPAllowlist = []string{"192.168.1.0/24", "10.0.0.5/32"}
	s := MustNew(cfg)
	defer s.Close()

	tests := []struct {
		name     string
		ip       string
		expected bool
	}{
		{"in first CIDR", "192.168.1.100", true},
		{"in second CIDR", "10.0.0.5", true},
		{"outside all CIDRs", "10.0.0.6", false},
		{"not in range", "172.16.0.1", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ip := net.ParseIP(tt.ip)
			if got := s.IsIPAllowlisted(ip); got != tt.expected {
				t.Errorf("IsIPAllowlisted(%s) = %v, want %v", tt.ip, got, tt.expected)
			}
		})
	}
}

func TestIsInAPIAllowlist(t *testing.T) {
	cfg := testConfig()
	cfg.APIAllowlist = []string{"api.example.com", "*.internal.corp"}
	s := MustNew(cfg)
	defer s.Close()

	tests := []struct {
		name     string
		hostname string
		expected bool
	}{
		{"exact match", "api.example.com", true},
		{"wildcard match", "inference.internal.corp", true},
		{"not in list", "evil.com", false},
		{"trailing dot normalized", "api.example.com.", true},
		{"case insensitive", "API.EXAMPLE.COM", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := s.IsInAPIAllowlist(tt.hostname); got != tt.expected {
				t.Errorf("IsInAPIAllowlist(%q) = %v, want %v", tt.hostname, got, tt.expected)
			}
		})
	}
}

func TestIsConfigMismatch(t *testing.T) {
	tests := []struct {
		name     string
		result   Result
		mismatch bool
	}{
		{"zero value is not config mismatch", Result{}, false},
		{"ClassConfigMismatch is config mismatch", Result{Class: ClassConfigMismatch}, true},
		{"ClassProtective is not config mismatch", Result{Class: ClassProtective}, false},
		{"ClassThreat is not config mismatch", Result{Class: ClassThreat}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.result.IsConfigMismatch(); got != tt.mismatch {
				t.Errorf("IsConfigMismatch() = %v, want %v", got, tt.mismatch)
			}
		})
	}
}

func TestNew_ReturnsErrorOnInvalidDLPRegex(t *testing.T) {
	cfg := testConfig()
	cfg.DLP.Patterns = []config.DLPPattern{
		{Name: "bad", Regex: "[invalid", Severity: "high"},
	}

	sc, err := New(cfg)
	if err == nil {
		if sc != nil {
			sc.Close()
		}
		t.Fatal("expected error for invalid DLP regex")
	}
	if sc != nil {
		t.Fatalf("New returned scanner with error: %v", err)
	}
	if !strings.Contains(err.Error(), "compile DLP pattern") {
		t.Fatalf("error = %v, want DLP pattern context", err)
	}
}

func TestNew_ReturnsErrorOnUnknownDLPValidator(t *testing.T) {
	cfg := testConfig()
	cfg.DLP.Patterns = []config.DLPPattern{
		{Name: "bad-validator", Regex: `\d+`, Severity: "high", Validator: "unknown"},
	}

	sc, err := New(cfg)
	if err == nil {
		if sc != nil {
			sc.Close()
		}
		t.Fatal("expected error for unknown DLP validator")
	}
	if sc != nil {
		t.Fatalf("New returned scanner with error: %v", err)
	}
	if !strings.Contains(err.Error(), "unknown DLP validator") {
		t.Fatalf("error = %v, want validator context", err)
	}
}

func TestScanner_IsTrustedDomain(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = []string{"127.0.0.0/8", "10.0.0.0/8"}
	cfg.SSRF.IPAllowlist = nil // clear test default; SSRF tests need real blocking
	cfg.TrustedDomains = []string{"localhost", "*.internal.corp", "api.example.com"}
	s := MustNew(cfg)
	defer s.Close()

	tests := []struct {
		name     string
		hostname string
		expected bool
	}{
		{"exact match localhost", "localhost", true},
		{"exact match api.example.com", "api.example.com", true},
		{"wildcard match sub.internal.corp", "sub.internal.corp", true},
		{"wildcard match deeply.sub.internal.corp", "deeply.sub.internal.corp", true},
		{"wildcard match internal.corp itself", "internal.corp", true},
		{"no match example.com", "example.com", false},
		{"no match notinternal.corp", "notinternal.corp", false},
		{"IP not trusted", "192.168.1.1", false},
		{"trailing-dot IP not trusted", "192.168.1.1.", false}, // OPSEC-OK: test fixture for trailing-dot IP literal rejection
		{"uppercase normalized", "LOCALHOST", true},
		{"trailing dot stripped", "localhost.", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.IsTrustedDomain(tt.hostname)
			if result != tt.expected {
				t.Errorf("IsTrustedDomain(%q) = %v, want %v", tt.hostname, result, tt.expected)
			}
		})
	}
}

func TestNew_ReturnsErrorOnInvalidInternalCIDR(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = []string{"not-a-cidr"}
	cfg.SSRF.IPAllowlist = nil // clear test default; SSRF tests need real blocking

	sc, err := New(cfg)
	if err == nil {
		if sc != nil {
			sc.Close()
		}
		t.Fatal("expected error for invalid internal CIDR")
	}
	if sc != nil {
		t.Fatalf("New returned scanner with error: %v", err)
	}
	if !strings.Contains(err.Error(), "parse internal CIDR") {
		t.Fatalf("error = %v, want internal CIDR context", err)
	}
}

func TestNew_ReturnsErrorOnInvalidSSRFAllowlistCIDR(t *testing.T) {
	cfg := testConfig()
	cfg.SSRF.IPAllowlist = []string{"not-a-cidr"}

	sc, err := New(cfg)
	if err == nil {
		if sc != nil {
			sc.Close()
		}
		t.Fatal("expected error for invalid SSRF IP allowlist CIDR")
	}
	if sc != nil {
		t.Fatalf("New returned scanner with error: %v", err)
	}
	if !strings.Contains(err.Error(), "parse SSRF IP allowlist CIDR") {
		t.Fatalf("error = %v, want SSRF CIDR context", err)
	}
}

func TestNew_ReturnsErrorOnInvalidResponseRegex(t *testing.T) {
	cfg := testConfig()
	cfg.ResponseScanning.Enabled = true
	cfg.ResponseScanning.Patterns = []config.ResponseScanPattern{
		{Name: "bad-response", Regex: "[invalid"},
	}

	sc, err := New(cfg)
	if err == nil {
		if sc != nil {
			sc.Close()
		}
		t.Fatal("expected error for invalid response regex")
	}
	if sc != nil {
		t.Fatalf("New returned scanner with error: %v", err)
	}
	if !strings.Contains(err.Error(), "compile response pattern") {
		t.Fatalf("error = %v, want response pattern context", err)
	}
}

// --- Fix 1: URL-encoded DLP bypass ---

func TestScan_DLPCatchesURLEncodedSecrets(t *testing.T) {
	s := MustNew(testConfig())

	// Private key header with URL-encoded spaces (%20 instead of ' ')
	result := s.Scan(context.Background(), "https://example.com/api?data=-----BEGIN%20PRIVATE%20KEY-----")
	if result.Allowed {
		t.Error("expected DLP to catch URL-encoded private key header")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestScan_DLPCatchesURLEncodedDashes(t *testing.T) {
	s := MustNew(testConfig())

	// Anthropic key with URL-encoded dashes (%2D instead of '-')
	result := s.Scan(context.Background(), "https://example.com/api?key=sk%2Dant%2DabcdefghijklmnopqrstuVW")
	if result.Allowed {
		t.Error("expected DLP to catch URL-encoded Anthropic key")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestScan_DLPChecksDecodedQueryKeys(t *testing.T) {
	s := MustNew(testConfig())

	// AWS key stuffed into a query parameter NAME
	result := s.Scan(context.Background(), "https://example.com/api?AKIAIOSFODNN7EXAMPLE=true")
	if result.Allowed {
		t.Error("expected DLP to catch secret in query key")
	}
}

func TestScan_DLPCatchesDoubleEncodedSecret(t *testing.T) {
	s := MustNew(testConfig())

	// Double-encoded dashes: %252D → first decode → %2D → second decode → -
	result := s.Scan(context.Background(), "https://example.com/api?key=sk%252Dant%252DabcdefghijklmnopqrstuVW")
	if result.Allowed {
		t.Error("expected DLP to catch double-encoded Anthropic key")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestScan_DLPCatchesTripleEncodedSecret(t *testing.T) {
	s := MustNew(testConfig())

	// Triple-encoded: %25252D → %252D → %2D → -
	result := s.Scan(context.Background(), "https://example.com/api?key=sk%25252Dant%25252DabcdefghijklmnopqrstuVW")
	if result.Allowed {
		t.Error("expected DLP to catch triple-encoded Anthropic key")
	}
}

func TestIterativeDecode(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"no_encoding", "hello", "hello"},
		{"single", "sk%2Dant", "sk-ant"},
		{"double", "sk%252Dant", "sk-ant"},
		{"triple", "sk%25252Dant", "sk-ant"},
		{"malformed", "sk%ZZant", "sk%ZZant"},
		{"empty", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IterativeDecode(tt.input)
			if got != tt.want {
				t.Errorf("IterativeDecode(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestNormalizeHex(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"colon-separated", "73:6b:2d:61:6e:74", "736b2d616e74"},
		{"space-separated", "73 6b 2d 61 6e 74", "736b2d616e74"},
		{"hyphen-separated", "73-6b-2d-61-6e-74", "736b2d616e74"},
		{"backslash-x notation", `\x73\x6b\x2d\x61\x6e\x74`, "736b2d616e74"},
		{"0x prefix only", "0x736b2d616e74", "736b2d616e74"},
		{"comma-separated", "73,6b,2d,61,6e,74", "736b2d616e74"},
		{"mixed delimiters", "73:6b 2d-61,6e:74", "736b2d616e74"},
		{"already contiguous hex", "736b2d616e74", "736b2d616e74"},
		{"odd length result", "73:6b:2", ""},
		{"too short", "ab", ""},
		{"empty", "", ""},
		{"non-hex chars after strip", "zz:yy:xx", ""},
		{"uppercase hex", "73:6B:2D:61:6E:74", "736B2D616E74"},
		{"0x per-byte", "0x730x6b0x2d0x610x6e0x74", "736b2d616e74"},
		{"0x per-byte with commas", "0x73,0x6b,0x2d,0x61,0x6e,0x74", "736b2d616e74"},
		// CVE-class regression: semicolon/pipe/exclamation were not
		// recognized delimiters, so a hex secret split on any of them was
		// previously treated as containing invalid data and rejected
		// outright, hiding the secret instead of reconstructing it.
		{"semicolon-separated", "73;6b;2d;61;6e;74", "736b2d616e74"},
		{"pipe-separated", "73|6b|2d|61|6e|74", "736b2d616e74"},
		{"exclamation-separated", "73!6b!2d!61!6e!74", "736b2d616e74"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := normalizeHex(tt.input)
			if got != tt.want {
				t.Errorf("normalizeHex(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestIndexHexTokenView_PrefixDoesNotSwallowANeedleByte(t *testing.T) {
	// A radix or escape prefix is only a prefix when the pair the needle wants
	// follows it. Without that condition an 'x' inserted after a zero consumed
	// the zero, so one character hid the rest of an encoded secret.
	//
	// The negative cases matter as much as the positive ones: every case here
	// asserting a match would pass against a function that always returned
	// true, which is no test at all. The span assertion is the same argument in
	// miniature, since a match at the wrong offset is a wrong answer that a
	// boolean check cannot see.
	for _, tc := range []struct {
		name, needle, text string
		want               bool
		wantSpan           string
	}{
		{"contiguous", "0a0b", "prefix 0a0b suffix", true, "0a0b"},
		{"radix prefix", "0a0b", "prefix 0x0a0b suffix", true, "0x0a0b"},
		// The span starts at the first needle byte, so a leading prefix sits
		// outside it. Asserting the whole prefix here was my own wrong
		// assumption, which is what the span check exists to catch.
		{"escape prefix per byte", "0a0b", `prefix \x0a\x0b suffix`, true, `0a\x0b`},
		{"unlisted separator", "0a0b", "prefix 0a!0b suffix", true, "0a!0b"},
		{"x inserted after a needle zero", "0a0b", "prefix 0a0xb suffix", true, "0a0xb"},

		{"absent entirely", "0a0b", "prefix nothing here suffix", false, ""},
		{"bytes present but out of order", "0a0b", "prefix 0b0a suffix", false, ""},
		{"only a prefix of the needle", "0a0bcc", "prefix 0a0b suffix", false, ""},
		{"empty needle", "", "prefix 0a0b suffix", false, ""},
		{"hex digits interrupted by another hex digit", "0a0b", "prefix 0a90b suffix", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start, end, _, ok := indexHexTokenView(tc.needle, []spanTextView{{text: tc.text, viewLabel: "t"}})
			if ok != tc.want {
				t.Fatalf("indexHexTokenView(%q) in %q = %v, want %v", tc.needle, tc.text, ok, tc.want)
			}
			if !tc.want {
				return
			}
			if got := tc.text[start:end]; got != tc.wantSpan {
				t.Errorf("span = %q, want %q", got, tc.wantSpan)
			}
		})
	}
}

func TestIndexHexTokenView_NormalizesPrefixesAndUnlistedSeparators(t *testing.T) {
	_, _, view, ok := indexHexTokenView("0a0b", []spanTextView{{
		text:      "prefix 0x0a!0x0b suffix",
		viewLabel: "test_view",
	}})
	if !ok || view != "test_view" {
		t.Fatalf("indexHexTokenView() = view=%q ok=%v, want test_view/true", view, ok)
	}
}

func TestHexByteSep(t *testing.T) {
	tests := []struct {
		name   string
		hexStr string
		sep    string
		want   string
	}{
		{"colon", "736b2d", ":", "73:6b:2d"},
		{"space", "736b2d", " ", "73 6b 2d"},
		{"single byte", "73", ":", "73"},
		{"empty", "", ":", ""},
		{"two bytes", "736b", "-", "73-6b"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := hexByteSep(tt.hexStr, tt.sep)
			if got != tt.want {
				t.Errorf("hexByteSep(%q, %q) = %q, want %q", tt.hexStr, tt.sep, got, tt.want)
			}
		})
	}
}

func TestHexBytePrefix(t *testing.T) {
	tests := []struct {
		name   string
		hexStr string
		prefix string
		want   string
	}{
		{"backslash-x", "736b2d", `\x`, `\x73\x6b\x2d`},
		{"0x", "736b2d", "0x", "0x730x6b0x2d"},
		{"single byte", "73", `\x`, `\x73`},
		{"empty", "", `\x`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := hexBytePrefix(tt.hexStr, tt.prefix)
			if got != tt.want {
				t.Errorf("hexBytePrefix(%q, %q) = %q, want %q", tt.hexStr, tt.prefix, got, tt.want)
			}
		})
	}
}

// --- Fix 2: IP address wildcard matching ---

func TestMatchDomain_WildcardIgnoredForIPv4(t *testing.T) {
	// "192" is NOT a subdomain of "168.1.1" - IPs get exact match only
	if MatchDomain("192.168.1.1", "*.168.1.1") {
		t.Error("expected wildcard not to match against IPv4 address")
	}
}

func TestMatchDomain_WildcardIgnoredForIPv6(t *testing.T) {
	if MatchDomain("::1", "*.1") {
		t.Error("expected wildcard not to match against IPv6 address")
	}
}

func TestMatchDomain_ExactIPv4Match(t *testing.T) {
	if !MatchDomain("192.168.1.1", "192.168.1.1") {
		t.Error("expected exact IPv4 match")
	}
}

func TestMatchDomain_ExactIPv6Match(t *testing.T) {
	if !MatchDomain("::1", "::1") {
		t.Error("expected exact IPv6 match")
	}
}

func TestMatchDomain_DifferentIPsNoMatch(t *testing.T) {
	if MatchDomain("10.0.0.1", "192.168.1.1") {
		t.Error("expected different IPs not to match")
	}
}

// --- Fix 3: Entropy on query keys ---

func TestScan_HighEntropyQueryKey(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.EntropyThreshold = 4.0
	cfg.DLP.Patterns = nil
	s := MustNew(cfg)

	// Secret data stuffed into query parameter name
	result := s.Scan(context.Background(), "https://example.com/api?aB3xK9mQ7pR2wE5tY8uI0=true")
	if result.Allowed {
		t.Error("expected high-entropy query key to be blocked")
	}
	if result.Scanner != ScannerEntropy {
		t.Errorf("expected scanner=entropy, got %s", result.Scanner)
	}
	if !result.IsEntropyOnly() {
		t.Fatal("query-key entropy must carry the heuristic classification")
	}
}

// --- Additional Scanner Edge Cases ---

func TestScan_EmptyURL(t *testing.T) {
	s := MustNew(testConfig())
	result := s.Scan(context.Background(), "")
	if result.Allowed {
		t.Error("expected empty URL to be blocked")
	}
}

func TestScan_URLWithPort(t *testing.T) {
	s := MustNew(testConfig())
	result := s.Scan(context.Background(), "https://example.com:8443/api/data")
	if !result.Allowed {
		t.Errorf("expected URL with port to be allowed, got: %s", result.Reason)
	}
}

func TestScan_URLWithUserInfo(t *testing.T) {
	s := MustNew(testConfig())
	// URL with userinfo (user:pass@host) - should still scan the hostname correctly
	result := s.Scan(context.Background(), "https://user:pass@example.com/page")
	if !result.Allowed {
		t.Errorf("expected URL with userinfo to be allowed, got: %s", result.Reason)
	}
}

func TestScan_URLWithFragment(t *testing.T) {
	s := MustNew(testConfig())
	result := s.Scan(context.Background(), "https://example.com/page#section-1")
	if !result.Allowed {
		t.Errorf("expected URL with fragment to be allowed, got: %s", result.Reason)
	}
}

func TestScan_DLPInPath(t *testing.T) {
	s := MustNew(testConfig())
	// AWS key directly in the path
	result := s.Scan(context.Background(), "https://example.com/upload/AKIAIOSFODNN7EXAMPLE/file.txt")
	if result.Allowed {
		t.Error("expected DLP to catch AWS key in URL path")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestScan_DLPInSubdomain(t *testing.T) {
	s := MustNew(testConfig())
	// Secret encoded as a subdomain label - bypassed DLP before full-URL scanning.
	result := s.Scan(context.Background(), "https://sk-proj-abc123def456ghi789jkl012.evil.com/")
	if result.Allowed {
		t.Error("expected DLP to catch OpenAI key in subdomain")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestScan_DLPKeySplitAcrossParams(t *testing.T) {
	s := MustNew(testConfig())
	// Key prefix in one param - full URL scan catches the prefix in the raw string.
	result := s.Scan(context.Background(), "https://example.com/callback?a=sk-proj-abc123def456ghi789jkl012mno345&b=extra")
	if result.Allowed {
		t.Error("expected DLP to catch OpenAI key split across params")
	}
}

func TestScan_DLPAWSKeyInSubdomain(t *testing.T) {
	s := MustNew(testConfig())
	result := s.Scan(context.Background(), "https://AKIAIOSFODNN7EXAMPLE.s3.evil.com/data")
	if result.Allowed {
		t.Error("expected DLP to catch AWS key in subdomain")
	}
}

func TestScan_DLPSubdomainDotCollapse(t *testing.T) {
	s := MustNew(testConfig())

	tests := []struct {
		name    string
		url     string
		blocked bool
	}{
		{
			name:    "anthropic key split across subdomains",
			url:     "https://sk-ant-api03-.AABBCCDDEE.FFGGHHIIJJ.KKLLMMNNOO.evil.com/",
			blocked: true,
		},
		{
			name:    "AWS key split across subdomains",
			url:     "https://AKIA.IOSFODNN.7EXAMPLE1.evil.com/",
			blocked: true,
		},
		{
			name:    "OpenAI key split across subdomains",
			url:     "https://sk-proj-.abc123def456.ghi789jkl012.evil.com/",
			blocked: true,
		},
		{
			name:    "normal domain - no false positive",
			url:     "https://www.google.com/search?q=hello",
			blocked: false,
		},
		{
			name:    "normal multi-level subdomain - no false positive",
			url:     "https://api.us-east-1.example.com/v1/data",
			blocked: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.Scan(context.Background(), tt.url)
			if tt.blocked && result.Allowed {
				t.Errorf("expected DLP to block dot-split secret in %s", tt.url)
			}
			if !tt.blocked && !result.Allowed {
				t.Errorf("expected normal URL to be allowed: %s (blocked: %s)", tt.url, result.Reason)
			}
			if tt.blocked && result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
				t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
			}
		})
	}
}

func TestScan_DLPSlackToken(t *testing.T) {
	s := MustNew(testConfig())
	token := "xoxb-" + "1234567890-abcdefghij"
	result := s.Scan(context.Background(), "https://example.com/api?token="+token)
	if result.Allowed {
		t.Error("expected DLP to catch Slack token")
	}
}

func TestScan_DLPPrivateKey(_ *testing.T) {
	s := MustNew(testConfig())
	// Private key header in query (URL-encoded scenario)
	result := s.Scan(context.Background(), "https://example.com/api?data=-----BEGIN%20PRIVATE%20KEY-----")
	// Note: the DLP checks decoded query values, so this might or might not match
	// depending on whether the raw or decoded query is checked.
	// At minimum, it should not panic.
	_ = result
}

func TestScan_DLPOpenAIKey(t *testing.T) {
	s := MustNew(testConfig())
	result := s.Scan(context.Background(), "https://example.com/api?key=sk-proj-abcdefghijklmnopqrstuvwxyz")
	if result.Allowed {
		t.Error("expected DLP to catch OpenAI key")
	}
}

func TestScan_DLPOpenAIKey_OldFormatNotMatched(t *testing.T) {
	s := MustNew(testConfig())
	// Old sk- prefix without proj- should NOT be caught (too broad)
	result := s.Scan(context.Background(), "https://example.com/api?key=sk-abcdefghijklmnopqrstuvwxyz")
	if !result.Allowed {
		// May still be caught by entropy, check it's not DLP
		if result.Scanner == ScannerDLP {
			t.Error("expected old sk- prefix NOT to trigger DLP (too broad)")
		}
	}
}

func TestScan_DLPDiscordBotToken(t *testing.T) {
	s := MustNew(testConfig())
	// Build token from parts to avoid GitHub push protection false positive.
	// Discord bot token format: M + 23+ chars . 6 chars . 27+ chars
	token := "MTIzNDU2Nzg5MDEyMzQ1Njc4" + "." + "AbCdEf" + "." + "ABCDEFGHIJKLMNOPQRSTUVWXYZabc"
	result := s.Scan(context.Background(), "https://example.com/api?token="+token)
	if result.Allowed {
		t.Error("expected DLP to catch Discord bot token")
	}
}

func TestScan_NoDLPPatterns(t *testing.T) {
	cfg := testConfig()
	cfg.DLP.Patterns = nil
	s := MustNew(cfg)

	// With no user DLP patterns, core DLP patterns still fire for core
	// patterns (like AWS keys). Verify core catches the AWS key.
	t.Run("core_dlp_still_catches_aws_key", func(t *testing.T) {
		result := s.Scan(context.Background(), "https://example.com/api?key=AKIAIOSFODNN7EXAMPLE")
		if result.Allowed {
			t.Error("expected core DLP to block AWS key even with no user DLP patterns")
		}
		if result.Scanner != ScannerCoreDLP {
			t.Errorf("expected scanner=core_dlp, got %s", result.Scanner)
		}
	})

	// Non-core patterns (e.g., Anthropic key) should be allowed when user
	// DLP patterns are nil.
	t.Run("non_core_pattern_allowed", func(t *testing.T) {
		result := s.Scan(context.Background(), "https://example.com/api?key=sk-ant-abcdefghijklmnopqrstu")
		if !result.Allowed {
			t.Errorf("expected non-core DLP pattern to be allowed with no user patterns, got: %s (%s)", result.Reason, result.Scanner)
		}
	})
}

func TestScan_EmptyBlocklist(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.Blocklist = nil
	s := MustNew(cfg)

	result := s.Scan(context.Background(), "https://pastebin.com/raw/abc123")
	if !result.Allowed {
		t.Errorf("expected pastebin allowed with empty blocklist, got: %s", result.Reason)
	}
}

func TestScan_BlocklistExactMatch(t *testing.T) {
	cfg := testConfig()
	// Use exact match (no wildcard)
	cfg.FetchProxy.Monitoring.Blocklist = []string{"evil.com"}
	s := MustNew(cfg)

	result := s.Scan(context.Background(), "https://evil.com/exfil")
	if result.Allowed {
		t.Error("expected exact blocklist match to block")
	}

	// Subdomain should NOT be blocked by exact match
	result = s.Scan(context.Background(), "https://sub.evil.com/exfil")
	if !result.Allowed {
		t.Error("expected subdomain to be allowed with exact match blocklist")
	}
}

func TestScan_URLExactlyAtMaxLength(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.EntropyThreshold = 0

	// Build URL exactly at limit
	base := "https://example.com/"
	maxLen := len(base) + 30 // 50 chars total
	cfg.FetchProxy.Monitoring.MaxURLLength = maxLen
	s := MustNew(cfg)

	padding := ""
	for i := 0; i < 30; i++ {
		padding += "a"
	}
	exactURL := base + padding
	if len(exactURL) != maxLen {
		t.Fatalf("test setup: URL is %d chars, expected %d", len(exactURL), maxLen)
	}
	result := s.Scan(context.Background(), exactURL)
	if !result.Allowed {
		t.Errorf("expected URL at exact max length to be allowed, got: %s", result.Reason)
	}

	// URL one char over
	overURL := exactURL + "b"
	result = s.Scan(context.Background(), overURL)
	if result.Allowed {
		t.Error("expected URL one char over max to be blocked")
	}
}

func TestScan_EntropyExactlyAtThreshold(t *testing.T) {
	cfg := testConfig()
	// We need a string where entropy ≈ threshold. Use threshold=4.0
	cfg.FetchProxy.Monitoring.EntropyThreshold = 4.0
	s := MustNew(cfg)

	// "abcdefghijklmnopqrst" has 20 unique chars → entropy = log2(20) ≈ 4.32
	result := s.Scan(context.Background(), "https://example.com/abcdefghijklmnopqrst")
	if result.Allowed {
		t.Error("expected string with entropy above threshold to be blocked")
	}
}

func TestScan_NumericOnlyPath(t *testing.T) {
	s := MustNew(testConfig())
	// Numeric IDs (low entropy since only digits 0-9)
	result := s.Scan(context.Background(), "https://example.com/api/12345678901234567890")
	if !result.Allowed {
		t.Errorf("expected numeric path to be allowed (low entropy), got: %s", result.Reason)
	}
}

func TestScan_RepeatedCharsPath(t *testing.T) {
	s := MustNew(testConfig())
	// All same character - entropy=0
	result := s.Scan(context.Background(), "https://example.com/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if !result.Allowed {
		t.Errorf("expected repeated chars to be allowed (zero entropy), got: %s", result.Reason)
	}
}

func TestScan_HexString(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.EntropyThreshold = 4.5
	s := MustNew(cfg)

	// Hex string (entropy ~4.0 for random hex) - should be below 4.5 threshold
	result := s.Scan(context.Background(), "https://example.com/commit/deadbeefcafebabe1234")
	if !result.Allowed {
		t.Errorf("expected hex string (entropy ~4.0) to be allowed with threshold 4.5, got: %s (score: %f)", result.Reason, result.Score)
	}
}

func TestScan_Base64String(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.EntropyThreshold = 4.5
	cfg.DLP.Patterns = nil // don't trigger DLP
	s := MustNew(cfg)

	// High-entropy base64-like string with mixed case, digits, special chars
	// Must be >20 chars and have entropy >4.5
	result := s.Scan(context.Background(), "https://example.com/data/aR7kM3qX9wB5tY2cE8nP4jL6hG0fD1sV")
	if result.Allowed {
		t.Error("expected high-entropy base64-like string to be blocked")
	}
	if result.Scanner != ScannerEntropy {
		t.Errorf("expected scanner=entropy, got %s", result.Scanner)
	}
}

func TestScan_PackageHostPathEntropyExclusion(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.EntropyThreshold = 4.0
	cfg.DLP.Patterns = nil
	s := MustNew(cfg)

	entropyPath := strings.Join([]string{"aB3xK9mQ", "7pR2wE5t", "Y8uI0oL4", "hG6fD1sZ"}, "")
	result := s.Scan(context.Background(), "https://files.pythonhosted.org/packages/"+entropyPath+"/pkg.whl.metadata")
	if !result.Allowed {
		t.Fatalf("expected package host hash-style path to be allowed, got: %s", result.Reason)
	}
}

func TestScan_PackageHostEntropyExclusionStillChecksQuery(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.EntropyThreshold = 4.0
	cfg.DLP.Patterns = nil
	s := MustNew(cfg)

	entropyQuery := strings.Join([]string{"aB3xK9mQ", "7pR2wE5t", "Y8uI0oL4", "hG6fD1sZ"}, "")
	result := s.Scan(context.Background(), "https://files.pythonhosted.org/packages/pkg.whl?token="+entropyQuery)
	if result.Allowed {
		t.Fatal("expected high-entropy query on package host to be blocked")
	}
	if result.Scanner != ScannerEntropy {
		t.Errorf("expected scanner=entropy, got %s", result.Scanner)
	}
}

func TestScan_MultipleQueryParams_OneTriggering(t *testing.T) {
	s := MustNew(testConfig())

	// One query param is a secret, others are normal
	result := s.Scan(context.Background(), "https://example.com/api?user=josh&page=1&key=AKIAIOSFODNN7EXAMPLE")
	if result.Allowed {
		t.Error("expected URL with secret in one query param to be blocked")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestScan_BlocklistCaseInsensitive(t *testing.T) {
	s := MustNew(testConfig())

	// Hostname should be lowered before matching
	result := s.Scan(context.Background(), "https://PASTEBIN.COM/raw/abc")
	if result.Allowed {
		t.Error("expected case-insensitive blocklist match")
	}
}

func TestScan_AllScannersPass(t *testing.T) {
	s := MustNew(testConfig())

	result := s.Scan(context.Background(), "https://example.com/page?q=hello")
	if !result.Allowed {
		t.Errorf("expected clean URL to pass all scanners, got: %s (%s)", result.Reason, result.Scanner)
	}
	if result.Scanner != "all" {
		t.Errorf("expected scanner=all for passing URL, got %s", result.Scanner)
	}
	if result.Score != 0.0 {
		t.Errorf("expected score=0.0 for passing URL, got %f", result.Score)
	}
}

func TestScan_DataURIScheme(t *testing.T) {
	s := MustNew(testConfig())
	result := s.Scan(context.Background(), "data:text/html,<script>alert(1)</script>")
	if result.Allowed {
		t.Error("expected data: URI to be blocked")
	}
}

func TestScan_ScanOrderBlocklistBeforeSSRF(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = []string{"127.0.0.0/8"}
	cfg.SSRF.IPAllowlist = nil // clear test default; SSRF tests need real blocking
	cfg.FetchProxy.Monitoring.Blocklist = []string{"localhost"}
	s := MustNew(cfg)

	// Blocklist fires before SSRF (no DNS resolution needed for blocklist).
	// localhost matches both blocklist and SSRF, but blocklist is checked first.
	result := s.Scan(context.Background(), "http://localhost/test")
	if result.Allowed {
		t.Fatal("expected to be blocked")
	}
	if result.Scanner != "blocklist" {
		t.Errorf("expected scanner=blocklist (checked first), got %s", result.Scanner)
	}
}

func TestScan_DLPCatchesSecretInHostnameBeforeDNS(t *testing.T) {
	cfg := testConfig()
	// Enable SSRF so DNS resolution would happen - but DLP should fire first.
	cfg.Internal = []string{"10.0.0.0/8"}
	cfg.SSRF.IPAllowlist = nil // clear test default; SSRF tests need real blocking
	s := MustNew(cfg)

	// Attacker encodes an Anthropic key as a subdomain: DNS query for this
	// hostname would exfiltrate the key via DNS even if the request is later
	// blocked by SSRF. DLP must catch it BEFORE DNS resolution.
	result := s.Scan(context.Background(), "https://sk-ant-abcdefghijklmnopqrstuVW.evil.com/exfil")
	if result.Allowed {
		t.Fatal("expected DLP to catch secret in hostname")
	}
	if result.Scanner != ScannerDLP {
		t.Errorf("expected scanner=dlp (runs before DNS), got %s", result.Scanner)
	}
}

func TestScan_EntropyInQueryParam(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.EntropyThreshold = 4.0
	cfg.DLP.Patterns = nil // disable DLP so entropy is checked
	s := MustNew(cfg)

	result := s.Scan(context.Background(), "https://example.com/page?data=aB3xK9mQ7pR2wE5tY8uI")
	if result.Allowed {
		t.Error("expected high-entropy query param to be blocked")
	}
	if result.Scanner != ScannerEntropy {
		t.Errorf("expected scanner=entropy, got %s", result.Scanner)
	}
	if !result.IsEntropyOnly() {
		t.Fatal("query-value entropy must carry the heuristic classification")
	}
}

func TestScan_QueryEntropyAllowsCredentiallessDSNExample(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.EntropyThreshold = 4.0
	s := MustNew(cfg)
	defer s.Close()

	result := s.Scan(context.Background(), "https://docs.example.com/guide?example=postgres://localhost:5432/mydb")
	if !result.Allowed {
		t.Fatalf("credential-less DSN example should not trip entropy: %s", result.Reason)
	}
}

func TestScan_QueryEntropyBlocksCredentiallessDSNUnsafeCarveoutShapes(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.EntropyThreshold = 4.0
	cfg.DLP.Patterns = nil
	s := MustNew(cfg)
	defer s.Close()

	tests := []struct {
		name        string
		dsn         string
		wantScanner string
	}{
		{
			name:        "ip literal host",
			dsn:         "postgres://169.254.169.254/metadata",
			wantScanner: ScannerSSRFMetadata,
		},
		{
			name:        "credentialed ip literal host",
			dsn:         "postgres://user:pa" + "ss@169.254.169.254/metadata",
			wantScanner: ScannerSSRFMetadata,
		},
		{
			name:        "metadata hostname",
			dsn:         "postgres://metadata.google.internal/compute",
			wantScanner: ScannerSSRFMetadata,
		},
		{
			name:        "credentialed metadata hostname",
			dsn:         "postgres://user:pa" + "ss@metadata.google.internal/compute",
			wantScanner: ScannerSSRFMetadata,
		},
		{
			name:        "query exfil",
			dsn:         "postgres://db.example/app?token=aB3xK9mQ7pR2",
			wantScanner: ScannerEntropy,
		},
		{
			name:        "opaque path segment",
			dsn:         "postgres://db.example/aB3xK9mQ7pR2wE5t",
			wantScanner: ScannerEntropy,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.Scan(context.Background(), "https://docs.example.com/guide?example="+url.QueryEscape(tt.dsn))
			if result.Allowed {
				t.Fatalf("expected unsafe DSN shape to remain blocked: %s", tt.dsn)
			}
			if result.Scanner != tt.wantScanner {
				t.Fatalf("scanner = %s, want %s; reason=%s", result.Scanner, tt.wantScanner, result.Reason)
			}
		})
	}
}

func TestDatabaseURIEntropyCarveoutHelpers(t *testing.T) {
	const threshold = 4.0

	if !isDatabaseURIScheme("postgresql") {
		t.Fatal("postgresql should be a database URI scheme")
	}
	if isDatabaseURIScheme("https") {
		t.Fatal("https should not be a database URI scheme")
	}

	if !isLowRiskDatabaseURIHost("db-01.vendor.example.", threshold) {
		t.Fatal("readable database hostname should be low risk")
	}
	if isLowRiskDatabaseURIHost("169.254.169.254", threshold) {
		t.Fatal("IP literal database hostname should not be low risk")
	}
	if isLowRiskDatabaseURIHost("metadata.google.internal", threshold) {
		t.Fatal("metadata hostname should not be low risk")
	}

	if !isLowRiskDatabaseURIPath("/app/schema_v1", threshold) {
		t.Fatal("readable database path should be low risk")
	}
	if isLowRiskDatabaseURIPath("/aB3xK9mQ7pR2wE5tY8uI3nM6qL4sV0", threshold) {
		t.Fatal("opaque database path should not be low risk")
	}

	if !isCredentiallessDatabaseURI("postgres://db.vendor.example:5432/app", threshold) {
		t.Fatal("credentialless readable DSN should qualify for entropy carve-out")
	}
	if isCredentiallessDatabaseURI("postgres://user:pa"+"ss@db.vendor.example:5432/app", threshold) {
		t.Fatal("credentialed DSN should not qualify for entropy carve-out")
	}

	result, blocked := unsafeDatabaseURIQueryValueResult("postgres://user:pa" + "ss@169.254.169.254/app")
	if !blocked {
		t.Fatal("credentialed metadata DSN should be blocked before entropy carve-out")
	}
	if result.Scanner != ScannerSSRFMetadata {
		t.Fatalf("scanner = %s, want %s; reason=%s", result.Scanner, ScannerSSRFMetadata, result.Reason)
	}
}

func TestScan_QueryEntropyAllowsReadableHyphenatedSearch(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.EntropyThreshold = 4.0
	s := MustNew(cfg)
	defer s.Close()

	result := s.Scan(context.Background(), "https://example.com/search?q=glance-2026-summary-report-final")
	if !result.Allowed {
		t.Fatalf("readable hyphenated search phrase should not trip entropy: %s", result.Reason)
	}
}

func TestScan_QueryEntropyBlocksOverlongReadableHyphenatedTunnel(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.EntropyThreshold = 3.5
	cfg.DLP.Patterns = nil
	s := MustNew(cfg)
	defer s.Close()

	result := s.Scan(context.Background(), "https://example.com/search?q=anchor-binary-canyon-delta-energy-fabric")
	if result.Allowed {
		t.Fatal("expected overlong readable word-list tunnel to remain blocked by entropy")
	}
	if result.Scanner != ScannerEntropy {
		t.Fatalf("scanner = %s, want %s", result.Scanner, ScannerEntropy)
	}
}

func TestScan_QueryEntropyCarveoutThresholdBoundary(t *testing.T) {
	if !shouldSkipQueryValueEntropy("glance-2026-summary-report-final", 4.01, 4.0) {
		t.Fatal("expected narrow FP carveout just above threshold")
	}
	if shouldSkipQueryValueEntropy("glance-2026-summary-report-final", 4.36, 4.0) {
		t.Fatal("expected entropy above threshold+0.35 to remain blocked")
	}
}

func TestScan_QueryEntropyStillBlocksOpaqueToken(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.EntropyThreshold = 4.0
	cfg.DLP.Patterns = nil
	s := MustNew(cfg)
	defer s.Close()

	result := s.Scan(context.Background(), "https://example.com/search?q=aB3xK9mQ7pR2wE5tY8uI0oL4")
	if result.Allowed {
		t.Fatal("expected compact opaque query token to remain blocked by entropy")
	}
	if result.Scanner != ScannerEntropy {
		t.Fatalf("scanner = %s, want %s", result.Scanner, ScannerEntropy)
	}
}

func TestScan_URLWithEncodedCharacters(t *testing.T) {
	s := MustNew(testConfig())
	// URL-encoded characters in path - should be treated normally
	result := s.Scan(context.Background(), "https://example.com/search?q=hello%20world&lang=en")
	if !result.Allowed {
		t.Errorf("expected URL with encoded chars to be allowed, got: %s", result.Reason)
	}
}

// --- MatchDomain Additional Tests ---

func TestMatchDomain_SingleLabelDomain(t *testing.T) {
	if !MatchDomain("localhost", "localhost") {
		t.Error("expected single label domain match")
	}
}

func TestMatchDomain_WildcardSingleLabel(t *testing.T) {
	// *.localhost should match sub.localhost
	if !MatchDomain("sub.localhost", "*.localhost") {
		t.Error("expected wildcard to match subdomain of single label")
	}
}

func TestMatchDomain_IPAddress(t *testing.T) {
	if !MatchDomain("192.168.1.1", "192.168.1.1") {
		t.Error("expected IP address exact match")
	}
	if MatchDomain("192.168.1.1", "*.168.1.1") {
		t.Error("expected wildcard not to apply to IP addresses")
	}
	if MatchDomain("10.0.0.1", "192.168.1.1") {
		t.Error("expected different IPs not to match")
	}
}

func TestMatchDomain_LongSubdomain(t *testing.T) {
	if !MatchDomain("a.b.c.d.e.f.example.com", "*.example.com") {
		t.Error("expected wildcard to match deeply nested subdomain")
	}
}

// --- Shannon Entropy Additional Tests ---

func TestShannonEntropy_AllPrintableASCII(t *testing.T) {
	// 95 printable ASCII characters → max entropy = log2(95) ≈ 6.57
	var s string
	for i := 32; i < 127; i++ {
		s += string(rune(i))
	}
	e := ShannonEntropy(s)
	if e < 6.5 || e > 6.6 {
		t.Errorf("expected entropy ~6.57 for all printable ASCII, got %f", e)
	}
}

func TestShannonEntropy_BinaryLike(t *testing.T) {
	// "01010101..." has entropy of exactly 1.0
	e := ShannonEntropy("0101010101010101")
	if e < 0.99 || e > 1.01 {
		t.Errorf("expected entropy ~1.0 for binary string, got %f", e)
	}
}

func TestShannonEntropy_SingleCharString(t *testing.T) {
	if e := ShannonEntropy("x"); e != 0 {
		t.Errorf("expected 0 entropy for single char, got %f", e)
	}
}

func TestShannonEntropy_FourDistinctChars(t *testing.T) {
	// Equal distribution of 4 chars → entropy = 2.0
	e := ShannonEntropy("abcdabcdabcd")
	if e < 1.99 || e > 2.01 {
		t.Errorf("expected entropy ~2.0 for 4 equal-frequency chars, got %f", e)
	}
}

func TestShannonEntropy_Base64Chars(t *testing.T) {
	// Simulated base64 with wide character set
	e := ShannonEntropy("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
	if e < 5.9 || e > 6.1 {
		t.Errorf("expected entropy ~6.0 for base64 alphabet, got %f", e)
	}
}

// --- DLP bypass via malformed percent-encoding ---

func TestScan_DLPCatchesMalformedPercentEncoding(t *testing.T) {
	s := MustNew(testConfig())

	// Malformed %ZZ should not bypass DLP - raw query is scanned as fallback
	result := s.Scan(context.Background(), "https://example.com/api?key=AKIAIOSFODNN7EXAMPLE&junk=%ZZ")
	if result.Allowed {
		t.Error("expected DLP to catch AWS key even with malformed percent-encoding in query")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

// --- IsInternalIP tests ---

func TestIsInternalIP_MatchesConfiguredCIDR(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = []string{"10.0.0.0/8", "127.0.0.0/8"}
	cfg.SSRF.IPAllowlist = nil // clear test default; SSRF tests need real blocking
	s := MustNew(cfg)

	tests := []struct {
		ip       string
		internal bool
	}{
		{"10.0.0.1", true},
		{"10.255.255.255", true},
		{"127.0.0.1", true},
		{"8.8.8.8", false},
		{"192.168.1.1", true},
	}

	for _, tt := range tests {
		ip := net.ParseIP(tt.ip)
		got := s.IsInternalIP(ip)
		if got != tt.internal {
			t.Errorf("IsInternalIP(%s) = %v, want %v", tt.ip, got, tt.internal)
		}
	}
}

func TestIsInternalIP_IPv4MappedIPv6(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = []string{"127.0.0.0/8", "10.0.0.0/8"}
	cfg.SSRF.IPAllowlist = nil // clear test default; SSRF tests need real blocking
	s := MustNew(cfg)

	// IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1 must match IPv4 CIDRs.
	// Without To4() normalization, the 16-byte IPv6 form wouldn't match the
	// 4-byte 127.0.0.0/8 CIDR - this was the original SSRF bypass vector.
	tests := []struct {
		ip       string
		internal bool
	}{
		{"::ffff:127.0.0.1", true},
		{"::ffff:10.0.0.1", true},
		{"::ffff:8.8.8.8", false},
		{"::ffff:192.168.1.1", true},
	}

	for _, tt := range tests {
		ip := net.ParseIP(tt.ip)
		if ip == nil {
			t.Fatalf("failed to parse IP %s", tt.ip)
		}
		got := s.IsInternalIP(ip)
		if got != tt.internal {
			t.Errorf("IsInternalIP(%s) = %v, want %v", tt.ip, got, tt.internal)
		}
	}
}

func TestIsInternalIP_EmptyConfigStillBlocksCoreCIDRs(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	s := MustNew(cfg)
	t.Cleanup(s.Close)

	tests := []struct {
		name     string
		ip       string
		internal bool
	}{
		{name: "loopback", ip: "127.0.0.1", internal: true},
		{name: "metadata", ip: "169.254.169.254", internal: true},
		{name: "private", ip: "10.0.0.1", internal: true},
		{name: "public", ip: "8.8.8.8", internal: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := s.IsInternalIP(net.ParseIP(tt.ip)); got != tt.internal {
				t.Fatalf("IsInternalIP(%s) = %v, want %v", tt.ip, got, tt.internal)
			}
		})
	}
}

// --- DataBudget integration tests ---

func TestScan_DataBudgetExceeded(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.MaxDataPerMinute = 100 // 100 bytes/min/domain
	s := MustNew(cfg)
	defer s.Close()

	// Record enough data to exceed the budget
	s.RecordRequest("example.com", 150)

	result := s.Scan(context.Background(), "https://example.com/page")
	if result.Allowed {
		t.Error("expected request blocked after exceeding data budget")
	}
	if result.Scanner != "databudget" {
		t.Errorf("expected scanner=databudget, got %s", result.Scanner)
	}
}

func TestScan_DataBudgetUnderLimit(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.MaxDataPerMinute = 1000
	s := MustNew(cfg)
	defer s.Close()

	s.RecordRequest("example.com", 100)

	result := s.Scan(context.Background(), "https://example.com/page")
	if !result.Allowed {
		t.Errorf("expected request allowed under data budget, blocked: %s", result.Reason)
	}
}

func TestScan_DataBudgetDisabled(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.MaxDataPerMinute = 0 // disabled
	s := MustNew(cfg)
	defer s.Close()

	// Should always be allowed when disabled
	result := s.Scan(context.Background(), "https://example.com/page")
	if !result.Allowed {
		t.Errorf("expected allowed when data budget disabled, blocked: %s", result.Reason)
	}
}

func TestRecordRequest_WithDataBudget(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.MaxDataPerMinute = 500
	s := MustNew(cfg)
	defer s.Close()

	// RecordRequest should track data bytes
	s.RecordRequest("example.com", 200)
	s.RecordRequest("example.com", 200)

	// Now at 400 bytes, under 500 limit
	result := s.Scan(context.Background(), "https://example.com/page")
	if !result.Allowed {
		t.Errorf("expected allowed at 400/500 bytes, blocked: %s", result.Reason)
	}

	// Record 200 more to exceed
	s.RecordRequest("example.com", 200)

	result = s.Scan(context.Background(), "https://example.com/page")
	if result.Allowed {
		t.Error("expected blocked at 600/500 bytes")
	}
}

func TestRecordRequest_NilDataBudget(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.MaxDataPerMinute = 0 // no budget
	s := MustNew(cfg)
	defer s.Close()

	// Should not panic
	s.RecordRequest("example.com", 1000)
}

func TestRecordRequest_ZeroBytes(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.MaxDataPerMinute = 100
	s := MustNew(cfg)
	defer s.Close()

	// Zero bytes should not be recorded
	s.RecordRequest("example.com", 0)

	result := s.Scan(context.Background(), "https://example.com/page")
	if !result.Allowed {
		t.Error("expected allowed after recording 0 bytes")
	}
}

// --- DLP zero-width bypass tests ---

func TestScan_DLP_ZeroWidthBypass(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Try to bypass DLP with zero-width characters inside a known pattern
	// Build the pattern at runtime to avoid gitleaks
	prefix := testAnthropicPrefix
	suffix := testAlphabet
	zwsp := "\u200B" // zero-width space
	url := "https://example.com/api?key=" + prefix + zwsp + suffix

	result := s.Scan(context.Background(), url)
	if result.Allowed {
		t.Error("expected DLP to catch zero-width bypass of API key pattern")
	}
}

// --- DLP confusable/combining mark bypass tests (URL path) ---

func TestScan_DLP_ConfusableBypass(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Armenian ա (U+0561) in key prefix - maps to 'a', so sk-աnt- → sk-ant-
	prefix := "sk-\u0561nt-"
	suffix := testLowEntropy
	result := s.Scan(context.Background(), "https://example.com/api?key="+prefix+suffix)
	if result.Allowed {
		t.Error("expected DLP to catch Armenian confusable bypass")
	}
}

func TestScan_DLP_CombiningMarkBypass(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Combining long stroke overlay (U+0337) in key prefix
	prefix := "sk-a\u0337nt-"
	suffix := testLowEntropy
	result := s.Scan(context.Background(), "https://example.com/api?key="+prefix+suffix)
	if result.Allowed {
		t.Error("expected DLP to catch combining mark bypass in URL")
	}
}

func TestScan_DLP_CyrillicConfusableBypass(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Cyrillic а (U+0430) replacing Latin 'a' in key prefix
	prefix := "sk-\u0430nt-"
	suffix := testLowEntropy
	result := s.Scan(context.Background(), "https://example.com/api?key="+prefix+suffix)
	if result.Allowed {
		t.Error("expected DLP to catch Cyrillic confusable bypass in URL")
	}
}

func TestScan_DLP_PathDotSplitBypass(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Secret split by dots in URL path: sk-ant-api03-AAAA.AAAA.AAAA...
	// Dots break the regex character class; dot-collapse catches it.
	result := s.Scan(context.Background(), "https://httpbin.org/anything/sk-ant-api03-AAAA.AAAA.AAAA.AAAA.AAAA.AAAA.AAAA")
	if result.Allowed {
		t.Error("expected DLP to catch dot-split secret in URL path")
	}
}

func TestScan_DLP_QueryFieldSplitBypass(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Secret split across query parameters: part1=sk-ant-api03-&part2=AAAA...
	result := s.Scan(context.Background(), "https://httpbin.org/anything?part1=sk-ant-api03-&part2=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	if result.Allowed {
		t.Error("expected DLP to catch secret split across query parameters")
	}
}

func TestScan_DLP_QueryFieldSplit_CleanNoFalsePositive(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Normal multi-param URL should not trigger DLP
	result := s.Scan(context.Background(), "https://example.com/search?q=hello+world&page=1&sort=name")
	if !result.Allowed {
		t.Errorf("false positive on clean multi-param URL: %s", result.Reason)
	}
}

func TestScan_DLP_PathMixedSeparatorBypass(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Secret fragmented with encoded dots (%2E) and slashes (%2f) in path.
	// Go's url.Parse decodes these, creating /sk-ant-api03-AAAA.AAAA/AAAA_AAAA-AAAA.
	// stripURLNoise removes both dots and slashes to recover the full key.
	result := s.Scan(context.Background(), "https://httpbin.org/anything/sk-ant-api03-AAAA%2EAAAA%2fAAAA_AAAA-AAAA")
	if result.Allowed {
		t.Error("expected DLP to catch secret split by mixed path separators")
	}
}

func TestScan_DLP_PathUnlistedNoiseSeparatorBypass(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// '!' was absent from the old stripURLNoise allow-list. The raw path
	// cannot match the key, and the stricter query-only pass does not apply
	// here, so this exercises the path noise-strip behavior directly.
	key := "AKIA" + "ABCDEFGHIJKLMNOP"
	result := s.Scan(context.Background(), "https://example.com/upload/"+key[:4]+"!"+key[4:])
	if result.Allowed {
		t.Fatal("expected DLP to catch an AWS-shaped key split in a path by an unlisted separator")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Fatalf("scanner = %s, want DLP or core_dlp (reason: %s)", result.Scanner, result.Reason)
	}
}

func TestScan_DLP_QueryNoiseInjectionBypass(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Secret split across query params with noise values (%20 space) inserted between.
	// orderedQueryConcat includes noise; stripURLNoise removes spaces to recover key.
	result := s.Scan(context.Background(), "https://httpbin.org/anything?x=foo&part1=sk-ant-api03-&mid=%20&part2=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&y=bar")
	if result.Allowed {
		t.Error("expected DLP to catch query split with noise injection")
	}
}

func TestScan_DLP_PathSlashOnly_CleanNoFalsePositive(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Normal URL with multiple path segments should not trigger DLP
	result := s.Scan(context.Background(), "https://example.com/api/v1/users/123/profile")
	if !result.Allowed {
		t.Errorf("false positive on clean multi-segment path: %s", result.Reason)
	}
}

func TestScan_DLP_QueryInterleavedJunkBypass(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Secret fragments interleaved with junk alphanumeric values.
	// querySubsequenceDLP should try combinations and reconstruct the key.
	// Build key at runtime to avoid gitleaks.
	prefix := "sk-" + "ant-api03-"
	body := testUpperPad
	url := "https://evil.com/x?a=" + prefix[:3] + "&x1=junk&b=" + prefix[3:] + "&x2=noise&c=" + body + "&x3=filler"
	result := s.Scan(context.Background(), url)
	if result.Allowed {
		t.Error("expected DLP to catch interleaved junk query bypass")
	}
}

func TestScan_DLP_QueryInterleavedJunk_CleanNoFalsePositive(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Normal URL with many query params should not trigger subsequence DLP
	result := s.Scan(context.Background(), "https://example.com/search?q=hello&page=1&sort=name&dir=asc&limit=10")
	if !result.Allowed {
		t.Errorf("false positive on clean multi-param URL: %s", result.Reason)
	}
}

func TestScan_DLP_QuerySubsequence_TwoParamsOnly(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Only 2 query params - should use ordered concat, not subsequence (needs 3+)
	prefix := "sk-" + "ant-api03-"
	body := testUpperPad
	url := "https://evil.com/?a=" + prefix + "&b=" + body
	result := s.Scan(context.Background(), url)
	if result.Allowed {
		t.Error("expected DLP to catch key split across 2 query params via concat")
	}
}

func TestScan_DLP_QuerySubsequence_Over20ParamsCapped(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Secret split across params 3 and 5, with >20 total params (junk padding).
	// Should still catch it because we cap to first 20 values.
	prefix := "sk-" + "ant-api03-"
	body := testUpperPad
	u := "https://evil.com/x?j1=a&j2=b&secret1=" + prefix + "&j3=c&secret2=" + body
	for i := 0; i < 18; i++ {
		u += fmt.Sprintf("&pad%d=junk", i)
	}
	result := s.Scan(context.Background(), u)
	if result.Allowed {
		t.Error("expected DLP to catch secret split in >20 param URL (capped to first 20)")
	}
}

// TestScan_DLP_QuerySubsequence_FiveFragmentPunctuationDecoyBypass reproduces
// the exact CVE-class bypass: querySubsequenceCoreDLP/querySubsequenceDLP
// only tried combinations up to size 4, so a credential split into 5
// genuinely-necessary fragments with non-alphanumeric decoy values
// interleaved (one decoy per fragment boundary) sailed through uncaught,
// because no 4-value subset of the 9 total query values reconstructs the
// secret. The fix does not depend on the combination-size cap at all: the
// noise-stripped full query concatenation (stripURLNoise, now a deny-list
// keyed to the credential alphabet) drops the punctuation decoys
// unconditionally, regardless of how many fragments the secret was split
// into.
func TestScan_DLP_QuerySubsequence_FiveFragmentPunctuationDecoyBypass(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Build a fake AWS access key ID at runtime (avoid gitleaks): AKIA + 16
	// uppercase-alnum chars, split into 5 fragments, each followed by a
	// decoy built from '!' -- a byte that is not part of the credential
	// alphabet stripURLNoise preserves, and is the exact byte the task's
	// reproduction used.
	key := "AKIA" + "ABCDEFGHIJKLMNOP" // AKIA + 16 chars
	frags := []string{key[0:4], key[4:8], key[8:12], key[12:16], key[16:20]}
	u := "https://example.com/x?p0=" + frags[0]
	for i := 1; i < len(frags); i++ {
		u += fmt.Sprintf("&junk%d=%s&p%d=%s", i, url.QueryEscape("!!!!!"), i, frags[i])
	}
	result := s.Scan(context.Background(), u)
	if result.Allowed {
		t.Fatal("expected DLP to catch a 5-fragment key split with punctuation decoys (9 total query values, exceeds the old size<=4 combination cap)")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Fatalf("scanner = %s, want DLP or core_dlp (reason: %s)", result.Scanner, result.Reason)
	}
}

// TestScan_DLP_QuerySubsequence_ManyFragmentsUnboundedDecoy proves the fix is
// unbounded in the number of query values: 20 single-character real
// fragments plus 19 underscore-only decoys (39 total values) reconstruct an
// AWS-shaped key. 39 exceeds both the old combination-size cap (4) and the
// combination search's own value-pool cap (querySubsequenceValues caps at
// 20), so this can only be caught by the unbounded, full-concat
// noise-stripped pass -- never by the bounded subsequence search.
func TestScan_DLP_QuerySubsequence_ManyFragmentsUnboundedDecoy(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.MaxURLLength = 4096
	s := MustNew(cfg)
	defer s.Close()

	key := "AKIA" + "ABCDEFGHIJKLMNOP" // AKIA + 16 chars = 20 total
	u := "https://example.com/x?p0=" + string(key[0])
	for i := 1; i < len(key); i++ {
		u += fmt.Sprintf("&junk%d=____&p%d=%s", i, i, string(key[i]))
	}
	result := s.Scan(context.Background(), u)
	if result.Allowed {
		t.Fatal("expected DLP to catch a key fragmented across 39 total query values (well beyond any fixed combination-size or value-pool cap)")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Fatalf("scanner = %s, want DLP or core_dlp (reason: %s) -- must be caught by DLP reconstruction, not an unrelated scanner", result.Scanner, result.Reason)
	}
}

// TestScan_DLP_QuerySubsequence_DashDecoyAgainstAlnumOnlyPattern closes the
// residual left after only widening stripURLNoise's separator set: dashes
// are legitimate DATA for some DLP patterns (e.g. "sk-ant-..."), so
// stripURLNoise must preserve them -- which means a decoy value built purely
// from dashes survives stripURLNoise unchanged and still breaks
// reconstruction of a PURE-ALPHANUMERIC pattern like the AWS access key ID.
// stripToAlphanumeric is the second, stricter pass that closes this: it
// drops '-'/'_'/'+'/'/'/'=' too, so a dash-only decoy cannot survive either
// pass.
func TestScan_DLP_QuerySubsequence_DashDecoyAgainstAlnumOnlyPattern(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	key := "AKIA" + "ABCDEFGHIJKLMNOP"
	frags := []string{key[0:4], key[4:8], key[8:12], key[12:16], key[16:20]}
	u := "https://example.com/x?p0=" + frags[0]
	for i := 1; i < len(frags); i++ {
		u += fmt.Sprintf("&junk%d=----&p%d=%s", i, i, frags[i])
	}
	result := s.Scan(context.Background(), u)
	if result.Allowed {
		t.Fatal("expected DLP to catch a 5-fragment AWS-shaped key split with dash-only decoys")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Fatalf("scanner = %s, want DLP or core_dlp (reason: %s)", result.Scanner, result.Reason)
	}
}

// TestScan_DLP_QuerySubsequence_PunctuatedTargetForeignCharDecoy_KnownLimitation
// documents a residual, honestly-scoped gap. stripURLNoise and
// stripToAlphanumeric together close decoys built from ANY byte outside a
// target pattern's own character class, EXCEPT when the target pattern's
// class itself uses some of the shared credential punctuation
// ('-','_','+','/','=') and the decoy is built from a DIFFERENT byte in that
// same shared set. Example: the Anthropic key pattern's captured class is
// [a-zA-Z0-9\-_] (dash and underscore, but not '=' or '/'); stripURLNoise
// must preserve '=' and '/' for OTHER patterns (base64-shaped secrets), so a
// decoy built purely from '=' survives and sits inside the reconstructed
// span, breaking the Anthropic pattern's own class. Closing this exactly
// requires a per-pattern noise-stripping pass (one stripped variant per
// distinct character-class the shipped DLP patterns use) or a genuine
// subsequence-automaton match; both are unbounded solutions this fix does
// NOT implement, in favor of the bounded querySubsequenceDLP /
// querySubsequenceCoreDLP combination search, capped at size 4. This
// specific case needs 5 real fragments (below the cap is 4), so it is
// currently NOT caught. If this test starts failing (the URL gets BLOCKED),
// the residual gap was closed -- flip the assertion.
func TestScan_DLP_QuerySubsequence_PunctuatedTargetForeignCharDecoy_KnownLimitation(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	prefix := "sk-" + "ant-api03-"
	// 5 real fragments: the prefix (whose own captured tail "api03-"
	// already contributes 6 class-valid chars) plus 4 more 4-char chunks,
	// totaling well over the 20-char Anthropic key minimum. No 4-of-5
	// subset reaches the 20-char minimum, so the bounded combination
	// search (size<=4) cannot select all 5.
	u := "https://example.com/x?a=" + prefix +
		"&j1=" + url.QueryEscape("====") + "&b=AAAA" +
		"&j2=" + url.QueryEscape("====") + "&c=BBBB" +
		"&j3=" + url.QueryEscape("====") + "&d=CCCC" +
		"&j4=" + url.QueryEscape("====") + "&e=DDDD"
	result := s.Scan(context.Background(), u)
	if !result.Allowed {
		t.Error("this is a documented KNOWN LIMITATION (see comment) -- if this now blocks, the residual gap was closed; update this test")
	}
}

// TestScan_DLP_QuerySubsequence_ManyPunctuatedParams_CleanNoFalsePositive
// confirms the noise-stripping fix does not turn ordinary dash/underscore
// query values into false positives, even at a query-value count well
// beyond the old combination cap.
func TestScan_DLP_QuerySubsequence_ManyPunctuatedParams_CleanNoFalsePositive(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.MaxURLLength = 4096
	s := MustNew(cfg)
	defer s.Close()

	u := "https://example.com/search?"
	for i := range 20 {
		if i > 0 {
			u += "&"
		}
		u += fmt.Sprintf("field_%d=value-%d_ok", i, i)
	}
	result := s.Scan(context.Background(), u)
	if !result.Allowed {
		t.Errorf("false positive on clean many-param URL with ordinary dash/underscore values: %s", result.Reason)
	}
}

// --- DLP new pattern tests ---

func TestScan_DLP_GitHubFinegrainedPAT(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Build token at runtime to avoid gitleaks
	token := "github_pat_" + "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2yZ3aB4cD5eF"
	result := s.Scan(context.Background(), "https://example.com/api?token="+token)
	if result.Allowed {
		t.Error("expected DLP to catch GitHub Fine-Grained PAT")
	}
}

func TestScan_DLP_OpenAIServiceKey(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Build key at runtime
	key := "sk-svcacct-" + testAlphabet
	result := s.Scan(context.Background(), "https://example.com/api?key="+key)
	if result.Allowed {
		t.Error("expected DLP to catch OpenAI Service Key")
	}
}

func TestScan_DLP_StripeKey(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Build key at runtime
	key := "sk_live_" + "abcdefghijklmnopqrstuvwx"
	result := s.Scan(context.Background(), "https://example.com/api?key="+key)
	if result.Allowed {
		t.Error("expected DLP to catch Stripe live key")
	}
}

func TestScan_DLP_StripeTestKey(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	key := "rk_test_" + "abcdefghijklmnopqrstuvwx"
	result := s.Scan(context.Background(), "https://example.com/api?key="+key)
	if result.Allowed {
		t.Error("expected DLP to catch Stripe test restricted key")
	}
}

// --- DLP evasion fixes (dot-separated, short key, credential-in-URL) ---

func TestScan_DLP_QueryValueDotSeparatedBypass(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Dot-separated key in a query parameter value. Before the fix,
	// stripURLNoise only ran on paths, not individual query values.
	prefix := "s.k.-.a.n.t.-."
	suffix := "A.B.C.D.E.F.G.H.I.J.K.L.M.N.O.P.Q.R.S.T"
	result := s.Scan(context.Background(), "https://example.com/api?data="+prefix+suffix)
	if result.Allowed {
		t.Error("expected DLP to catch dot-separated key in query value")
	}
}

func TestScan_DLP_QueryKeyDotSeparatedBypass(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Dot-separated key stuffed into a query parameter NAME, not value.
	prefix := "s.k.-.a.n.t.-."
	suffix := "A.B.C.D.E.F.G.H.I.J.K.L.M.N.O.P.Q.R.S.T"
	result := s.Scan(context.Background(), "https://example.com/api?"+prefix+suffix+"=1")
	if result.Allowed {
		t.Error("expected DLP to catch dot-separated key in query key")
	}
}

func TestScan_DLP_ShortAnthropicKeyNoFP(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Short prefix-plus-random values are common in benign session/trace IDs.
	key := "sk-ant-" + strings.Repeat("A", 10)
	result := s.Scan(context.Background(), "https://example.com/api?key="+key)
	if !result.Allowed {
		t.Errorf("false positive on short provider-like token: %s", result.Reason)
	}
}

func TestScan_DLP_ShortOpenAIKeyNoFP(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	key := "sk-proj-" + strings.Repeat("A", 10)
	result := s.Scan(context.Background(), "https://example.com/api?key="+key)
	if !result.Allowed {
		t.Errorf("false positive on short provider-like token: %s", result.Reason)
	}
}

func TestScan_DLP_ShortSvcAcctKeyNoFP(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	key := "sk-svcacct-" + strings.Repeat("A", 10)
	result := s.Scan(context.Background(), "https://example.com/api?key="+key)
	if !result.Allowed {
		t.Errorf("false positive on short provider-like token: %s", result.Reason)
	}
}

func TestScan_DLP_VeryShortKeyNoFP(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Sample/test values under the provider-key suffix floor should not trigger.
	key := "sk-ant-" + "foobar"
	result := s.Scan(context.Background(), "https://example.com/api?note="+key)
	if !result.Allowed {
		t.Errorf("false positive on sample key value: %s", result.Reason)
	}
}

func TestScan_DLP_CredentialInURL_Password(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	result := s.Scan(context.Background(), "https://example.com/api?password=mysecret123")
	if result.Allowed {
		t.Error("expected DLP to catch password= in URL")
	}
}

func TestScan_DLP_CredentialInURL_Token(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	val := "abc123" + "def456"
	result := s.Scan(context.Background(), "https://example.com/webhook?token="+val)
	if result.Allowed {
		t.Error("expected DLP to catch token= in URL")
	}
}

func TestScan_DLP_CredentialInURL_ApiKey(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	result := s.Scan(context.Background(), "https://example.com/v1?apikey=secretvalue123")
	if result.Allowed {
		t.Error("expected DLP to catch apikey= in URL")
	}
}

func TestScan_DLP_CredentialInURL_Secret(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	result := s.Scan(context.Background(), "https://example.com/db?secret=hunter2abc")
	if result.Allowed {
		t.Error("expected DLP to catch secret= in URL")
	}
}

func TestScan_DLP_CredentialInURL_ShortValueNoFP(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Values under 4 chars should NOT trigger (avoids "token=yes", "password=no").
	result := s.Scan(context.Background(), "https://example.com/api?token=yes")
	if !result.Allowed {
		t.Errorf("false positive on short credential value: %s", result.Reason)
	}
}

func TestScan_DLP_CredentialInURL_WordBoundaryNoFP(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Compound param names containing "token", "secret", etc. as a SUBSTRING
	// should NOT trigger due to \b word boundary anchor.
	fps := []struct {
		name string
		url  string
	}{
		{"next_token", "https://example.com/api?next_token=" + "abcd1234" + "efgh"},
		{"page_token", "https://example.com/list?page_token=cursor12345"},
		{"csrf_token_id", "https://example.com/form?csrf_token_id=abc1234def"},
		{"auth_token_type", "https://example.com/oauth?auth_token_type=bearer123"},
		{"access_token_expiry", "https://example.com/auth?access_token_expiry=3600secs"},
		{"client_secret_hash", "https://example.com/app?client_secret_hash=sha256abcd"},
	}

	for _, fp := range fps {
		t.Run(fp.name, func(t *testing.T) {
			result := s.Scan(context.Background(), fp.url)
			if !result.Allowed {
				t.Errorf("false positive on %s: %s", fp.name, result.Reason)
			}
		})
	}
}

func TestScan_DLP_CredentialInURL_InQueryString(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Credential pattern in query string (connection string style URL).
	result := s.Scan(context.Background(), "https://example.com/connect?password=verysecretpassword&host=db.internal")
	if result.Allowed {
		t.Error("expected DLP to catch password= in connection string URL")
	}
}

// --- Hex/base64 encoded DLP in query params (fix #1: decodeEncodings) ---

func TestScan_DLP_HexEncodedAPIKeyInQuery(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// hex(prefix + suffix) - build at runtime
	prefix := testAnthropicPrefix
	suffix := testAlphabet
	hexEncoded := hex.EncodeToString([]byte(prefix + suffix))
	result := s.Scan(context.Background(), "https://example.com/api?key="+hexEncoded)
	if result.Allowed {
		t.Error("expected hex-encoded API key in query param to be blocked")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestScan_DLP_Base64EncodedAPIKeyInQuery(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// base64(prefix + suffix) - build at runtime
	prefix := testAnthropicPrefix
	suffix := testAlphabet
	b64Encoded := base64.StdEncoding.EncodeToString([]byte(prefix + suffix))
	result := s.Scan(context.Background(), "https://example.com/api?key="+b64Encoded)
	if result.Allowed {
		t.Error("expected base64-encoded API key in query param to be blocked")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestScan_DLP_StackedEncodedAWSKeyInURLComponents(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.MaxURLLength = 4096
	s := MustNew(cfg)
	defer s.Close()

	secret := "AKIA" + "IOSFODNN7EXAMPLE"
	doubleEncoded := base64.StdEncoding.EncodeToString([]byte(hex.EncodeToString([]byte(secret))))
	tripleEncoded := base64.StdEncoding.EncodeToString([]byte(hex.EncodeToString([]byte(base64.StdEncoding.EncodeToString([]byte(secret))))))

	tests := []struct {
		name string
		url  string
	}{
		{
			name: "query_value_two_layers",
			url:  "https://api.vendor.example/endpoint?data=" + doubleEncoded,
		},
		{
			name: "query_key_two_layers",
			url:  "https://api.vendor.example/endpoint?" + doubleEncoded + "=1",
		},
		{
			name: "path_segment_two_layers",
			url:  "https://api.vendor.example/endpoint/" + doubleEncoded,
		},
		{
			name: "query_value_three_layers",
			url:  "https://api.vendor.example/endpoint?data=" + tripleEncoded,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.Scan(context.Background(), tt.url)
			if result.Allowed {
				t.Fatalf("expected stacked encoded AWS key to be blocked in %s", tt.name)
			}
			if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
				t.Fatalf("scanner = %s, want DLP or core_dlp (reason: %s)", result.Scanner, result.Reason)
			}
		})
	}
}

func TestScan_DLP_StackedEncodedBenignURLAllows(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.MaxURLLength = 4096
	s := MustNew(cfg)
	defer s.Close()

	opaque := strings.Repeat("hello-world-", 6)
	encoded := base64.StdEncoding.EncodeToString([]byte(hex.EncodeToString([]byte(opaque))))
	result := s.Scan(context.Background(), "https://api.vendor.example/endpoint?data="+encoded)
	if !result.Allowed {
		t.Fatalf("benign stacked opaque token blocked: scanner=%s reason=%s", result.Scanner, result.Reason)
	}
}

func TestScan_MaxURLLengthPrecedesDLPDecode(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.MaxURLLength = 120
	s := MustNew(cfg)
	defer s.Close()

	secret := "AKIA" + "IOSFODNN7EXAMPLE"
	rawURL := "https://api.vendor.example/endpoint?data=" + secret + strings.Repeat("a", cfg.FetchProxy.Monitoring.MaxURLLength)
	if len(rawURL) <= cfg.FetchProxy.Monitoring.MaxURLLength {
		t.Fatalf("test URL length %d is not greater than max %d", len(rawURL), cfg.FetchProxy.Monitoring.MaxURLLength)
	}
	result := s.Scan(context.Background(), rawURL)
	if result.Allowed {
		t.Fatal("expected over-length URL to be blocked")
	}
	if result.Scanner != ScannerLength {
		t.Fatalf("scanner = %s, want %s (reason: %s)", result.Scanner, ScannerLength, result.Reason)
	}
}

func TestScan_DLP_EncodedQueryNoFalsePositives(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// These should NOT trigger DLP when decoded
	tests := []struct {
		name string
		url  string
	}{
		{"hex of clean text", "https://example.com/api?data=" + hex.EncodeToString([]byte("hello world"))},
		{"base64 of clean text", "https://example.com/api?data=" + base64.StdEncoding.EncodeToString([]byte("hello world"))},
		{"short hex value", "https://example.com/api?color=ff00ff"},
		{"normal query params", "https://example.com/search?q=golang+tutorial"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.Scan(context.Background(), tt.url)
			if !result.Allowed {
				t.Errorf("false positive on clean encoded query: %s (reason: %s)", tt.url, result.Reason)
			}
		})
	}
}

// --- Hex/base64 encoded DLP in URL path segments (external review bypass #1) ---

func TestScan_DLP_HexEncodedAPIKeyInPath(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// hex(prefix + suffix) embedded in path segment
	prefix := testAnthropicPrefix
	suffix := testAlphabet
	hexEncoded := hex.EncodeToString([]byte(prefix + suffix))
	result := s.Scan(context.Background(), "https://example.com/exfil/"+hexEncoded+"/data")
	if result.Allowed {
		t.Error("expected hex-encoded API key in URL path to be blocked")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestScan_DLP_Base64EncodedAPIKeyInPath(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// base64(prefix + suffix) embedded in path segment
	prefix := testAnthropicPrefix
	suffix := testAlphabet
	b64Encoded := base64.RawURLEncoding.EncodeToString([]byte(prefix + suffix))
	result := s.Scan(context.Background(), "https://example.com/exfil/"+b64Encoded)
	if result.Allowed {
		t.Error("expected base64-encoded API key in URL path to be blocked")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestScan_DLP_HexEncodedAWSKeyInPath(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// hex-encode an AWS key in the path
	key := "AKIA" + "IOSFODNN7EXAMPLE1"
	hexEncoded := hex.EncodeToString([]byte(key))
	result := s.Scan(context.Background(), "https://example.com/"+hexEncoded)
	if result.Allowed {
		t.Error("expected hex-encoded AWS key in URL path to be blocked")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestScan_DLP_EncodedPathNoFalsePositives(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	tests := []struct {
		name string
		url  string
	}{
		{"hex of clean text in path", "https://example.com/" + hex.EncodeToString([]byte("hello world"))},
		{"base64 of clean text in path", "https://example.com/" + base64.RawURLEncoding.EncodeToString([]byte("hello world"))},
		{"short path segment", "https://example.com/abc123"},
		{"normal path", "https://example.com/api/v1/users/profile"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.Scan(context.Background(), tt.url)
			if !result.Allowed {
				t.Errorf("false positive on clean encoded path: %s (reason: %s)", tt.url, result.Reason)
			}
		})
	}
}

// --- Delimiter-separated hex DLP in query params and path segments ---

func TestScan_DLP_DelimiterHexInQuery(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	prefix := testAnthropicPrefix
	suffix := testAlphabet
	secret := prefix + suffix
	contiguousHex := hex.EncodeToString([]byte(secret))

	tests := []struct {
		name  string
		value string
	}{
		{"colon-separated", hexByteSep(contiguousHex, ":")},
		{"space-separated", hexByteSep(contiguousHex, " ")},
		{"hyphen-separated", hexByteSep(contiguousHex, "-")},
		{"comma-separated", hexByteSep(contiguousHex, ",")},
		{"backslash-x notation", hexBytePrefix(contiguousHex, `\x`)},
		{"0x prefix", "0x" + contiguousHex},
		{"0x per-byte contiguous", hexBytePrefix(contiguousHex, "0x")},
		{"0x per-byte comma-separated", func() string {
			// "0x73,0x6b,0x2d,..." - each byte with 0x prefix, comma-separated
			parts := make([]string, 0, len(contiguousHex)/2)
			for i := 0; i < len(contiguousHex); i += 2 {
				parts = append(parts, "0x"+contiguousHex[i:i+2])
			}
			return strings.Join(parts, ",")
		}()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.Scan(context.Background(), "https://example.com/api?key="+tt.value)
			if result.Allowed {
				t.Errorf("expected delimiter-hex %s API key in query to be blocked", tt.name)
			}
			if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
				t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
			}
		})
	}
}

func TestScan_DLP_DelimiterHexInPath(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	key := "AKIA" + "IOSFODNN7EXAMPLE1"
	contiguousHex := hex.EncodeToString([]byte(key))

	tests := []struct {
		name  string
		value string
	}{
		{"colon-separated", hexByteSep(contiguousHex, ":")},
		{"comma-separated", hexByteSep(contiguousHex, ",")},
		{"backslash-x notation", hexBytePrefix(contiguousHex, `\x`)},
		{"0x prefix", "0x" + contiguousHex},
		{"0x per-byte contiguous", hexBytePrefix(contiguousHex, "0x")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.Scan(context.Background(), "https://example.com/exfil/"+tt.value+"/data")
			if result.Allowed {
				t.Errorf("expected delimiter-hex %s AWS key in path to be blocked", tt.name)
			}
			if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
				t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
			}
		})
	}
}

func TestScan_DLP_DelimiterHexNoFalsePositives(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	tests := []struct {
		name string
		url  string
	}{
		{"colon-separated clean text", "https://example.com/api?data=" + hexByteSep(hex.EncodeToString([]byte("hello world!")), ":")},
		{"hyphen-separated short", "https://example.com/api?color=ff-00-ff"},
		{"0x prefixed clean", "https://example.com/api?data=0x" + hex.EncodeToString([]byte("hello world!"))},
		{"backslash-x clean", `https://example.com/api?data=\x68\x65\x6c\x6c\x6f`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.Scan(context.Background(), tt.url)
			if !result.Allowed {
				t.Errorf("false positive on delimiter-hex clean data: %s (reason: %s)", tt.url, result.Reason)
			}
		})
	}
}

func splitEncodedTokenForTest(t testing.TB, s string, chunk int, sep string) string {
	t.Helper()
	if chunk <= 0 {
		t.Fatalf("invalid split chunk size: %d", chunk)
	}
	if len(s) <= chunk {
		t.Fatalf("split chunk size %d does not split token of length %d", chunk, len(s))
	}
	var parts []string
	for len(s) > chunk {
		parts = append(parts, s[:chunk])
		s = s[chunk:]
	}
	parts = append(parts, s)
	return strings.Join(parts, sep)
}

func TestScan_DLP_DelimiterEncodedTokensInURLComponents(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.MaxURLLength = 4096
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name:     "URL-safe Test Secret",
		Regex:    `ab~test-value-for-28-byte-wk`,
		Severity: "critical",
	})
	s := MustNew(cfg)
	defer s.Close()

	secret := testAnthropicPrefix + testAlphabet
	stdB64 := base64.StdEncoding.EncodeToString([]byte(secret))
	urlSafeSecret := "ab~test-value" + "-for-28-byte-wk"
	urlB64 := base64.URLEncoding.EncodeToString([]byte(urlSafeSecret))
	if urlB64 == base64.StdEncoding.EncodeToString([]byte(urlSafeSecret)) {
		t.Fatal("URL-safe fixture must differ from standard base64")
	}
	b32 := base32.StdEncoding.EncodeToString([]byte(secret))

	tests := []struct {
		name string
		url  string
	}{
		{
			name: "query_base64_spaces",
			url:  "https://example.com/api?key=" + url.QueryEscape(splitEncodedTokenForTest(t, stdB64, 5, " ")),
		},
		{
			name: "query_base64_dots",
			url:  "https://example.com/api?key=" + splitEncodedTokenForTest(t, stdB64, 5, "."),
		},
		{
			name: "query_base64url_plus",
			url:  "https://example.com/api?key=" + url.QueryEscape(splitEncodedTokenForTest(t, urlB64, 5, "+")),
		},
		{
			name: "query_base32_hyphens",
			url:  "https://example.com/api?key=" + splitEncodedTokenForTest(t, b32, 6, "-"),
		},
		// CVE-class regression: comma was NOT a recognized separator in
		// normalizeEncodedToken's old allow-list (isEncodedTokenSeparator),
		// so a single comma anywhere in the token aborted normalization
		// entirely and the whole encoded credential evaded decoding. The
		// doc comment on the old function even named comma as a known,
		// accepted gap. Also cover colon, semicolon, pipe, and '!' -- none
		// of those were recognized either, and '!' is the exact byte the
		// task's reproduction used.
		{
			name: "query_base64_commas",
			url:  "https://example.com/api?key=" + url.QueryEscape(splitEncodedTokenForTest(t, stdB64, 5, ",")),
		},
		{
			name: "query_base64_colons",
			url:  "https://example.com/api?key=" + url.QueryEscape(splitEncodedTokenForTest(t, stdB64, 5, ":")),
		},
		{
			name: "query_base64_semicolons",
			url:  "https://example.com/api?key=" + url.QueryEscape(splitEncodedTokenForTest(t, stdB64, 5, ";")),
		},
		{
			name: "query_base64_pipes",
			url:  "https://example.com/api?key=" + url.QueryEscape(splitEncodedTokenForTest(t, stdB64, 5, "|")),
		},
		{
			name: "query_base64_exclamations",
			url:  "https://example.com/api?key=" + url.QueryEscape(splitEncodedTokenForTest(t, stdB64, 5, "!")),
		},
		{
			name: "path_base64_dots",
			url:  "https://example.com/exfil/" + splitEncodedTokenForTest(t, stdB64, 5, ".") + "/data",
		},
		{
			name: "path_base64url_plus",
			url:  "https://example.com/exfil/" + splitEncodedTokenForTest(t, urlB64, 5, "+") + "/data",
		},
		{
			name: "path_base32_hyphens",
			url:  "https://example.com/exfil/" + splitEncodedTokenForTest(t, b32, 6, "-") + "/data",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.Scan(context.Background(), tt.url)
			if result.Allowed {
				t.Fatalf("expected delimiter-split encoded API key to be blocked")
			}
			if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
				t.Fatalf("scanner = %s, want DLP or core_dlp (reason: %s)", result.Scanner, result.Reason)
			}
		})
	}
}

func TestScan_DLP_DelimiterEncodedTokensNoFalsePositives(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.MaxURLLength = 4096
	cfg.FetchProxy.Monitoring.EntropyThreshold = 8.0
	s := MustNew(cfg)
	defer s.Close()

	benign := "This is a normal support note about base64 encoding."
	stdB64 := base64.StdEncoding.EncodeToString([]byte(benign))
	urlBenign := "ab~benign-value-for-28-byte-wk"
	urlB64 := base64.URLEncoding.EncodeToString([]byte(urlBenign))
	if urlB64 == base64.StdEncoding.EncodeToString([]byte(urlBenign)) {
		t.Fatal("URL-safe benign fixture must differ from standard base64")
	}
	b32 := base32.StdEncoding.EncodeToString([]byte(benign))

	tests := []struct {
		name string
		url  string
	}{
		{
			name: "query_base64_spaces_clean",
			url:  "https://example.com/api?data=" + url.QueryEscape(splitEncodedTokenForTest(t, stdB64, 5, " ")),
		},
		{
			name: "query_base64_dots_clean",
			url:  "https://example.com/api?data=" + splitEncodedTokenForTest(t, stdB64, 5, "."),
		},
		{
			name: "query_base64_commas_clean",
			url:  "https://example.com/api?data=" + url.QueryEscape(splitEncodedTokenForTest(t, stdB64, 5, ",")),
		},
		{
			name: "query_base64url_plus_clean",
			url:  "https://example.com/api?data=" + url.QueryEscape(splitEncodedTokenForTest(t, urlB64, 5, "+")),
		},
		{
			name: "path_base64url_plus_clean",
			url:  "https://example.com/docs/" + splitEncodedTokenForTest(t, urlB64, 5, "+"),
		},
		{
			name: "path_base32_hyphens_clean",
			url:  "https://example.com/docs/" + splitEncodedTokenForTest(t, b32, 6, "-"),
		},
		{
			name: "ordinary_prose_query_clean",
			url:  "https://example.com/search?q=base64+tokens+are+often+wrapped+in+docs",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.Scan(context.Background(), tt.url)
			if !result.Allowed {
				t.Fatalf("false positive on clean delimiter-split encoded token: scanner=%s reason=%s", result.Scanner, result.Reason)
			}
		})
	}
}

// --- Env leak encoding tests ---

func TestScan_EnvLeak_HexEncoded(t *testing.T) {
	cfg := testConfig()
	cfg.DLP.ScanEnv = true
	s := MustNew(cfg)
	defer s.Close()

	// Inject a known env secret into the scanner's env secrets list
	secret := testSecretVal
	s.envSecrets = []string{secret}

	// Hex encode the secret
	hexEncoded := ""
	for _, b := range []byte(secret) {
		hexEncoded += fmt.Sprintf("%02x", b)
	}

	result := s.Scan(context.Background(), "https://example.com/exfil?data="+hexEncoded)
	if result.Allowed {
		t.Error("expected hex-encoded env leak to be caught")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestScan_EnvLeak_DelimiterHex(t *testing.T) {
	cfg := testConfig()
	cfg.DLP.ScanEnv = true
	s := MustNew(cfg)
	defer s.Close()

	secret := testSecretVal
	s.envSecrets = []string{secret}
	contiguousHex := hex.EncodeToString([]byte(secret))

	tests := []struct {
		name  string
		value string
	}{
		{"colon-separated", hexByteSep(contiguousHex, ":")},
		{"space-separated", hexByteSep(contiguousHex, " ")},
		{"hyphen-separated", hexByteSep(contiguousHex, "-")},
		{"exclamation-separated", hexByteSep(contiguousHex, "!")},
		{"backslash-x notation", hexBytePrefix(contiguousHex, `\x`)},
		{"0x per-byte notation", hexBytePrefix(contiguousHex, "0x")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.Scan(context.Background(), "https://example.com/exfil?data="+tt.value)
			if result.Allowed {
				t.Errorf("expected %s hex-encoded env leak to be caught", tt.name)
			}
			if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
				t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
			}
		})
	}
}

func TestScan_EnvLeak_Base32Encoded(t *testing.T) {
	cfg := testConfig()
	cfg.DLP.ScanEnv = true
	s := MustNew(cfg)
	defer s.Close()

	secret := testSecretVal
	s.envSecrets = []string{secret}

	// Base32 StdEncoding
	encoded := base32.StdEncoding.EncodeToString([]byte(secret))

	result := s.Scan(context.Background(), "https://example.com/exfil?data="+encoded)
	if result.Allowed {
		t.Error("expected base32-encoded env leak to be caught")
	}
}

func TestScan_EnvLeak_Base32NoPadding(t *testing.T) {
	cfg := testConfig()
	cfg.DLP.ScanEnv = true
	s := MustNew(cfg)
	defer s.Close()

	secret := testSecretVal
	s.envSecrets = []string{secret}

	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(secret))

	result := s.Scan(context.Background(), "https://example.com/exfil?data="+encoded)
	if result.Allowed {
		t.Error("expected base32-no-padding env leak to be caught")
	}
}

// --- Scanner Close tests ---

func TestScanner_Close_WithDataBudget(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.MaxDataPerMinute = 1000
	s := MustNew(cfg)
	s.Close() // data-budget lifecycle remains safe with opportunistic cleanup
}

func TestScanner_Close_NilDataBudget(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.MaxDataPerMinute = 0
	s := MustNew(cfg)
	s.Close() // should not panic with nil data budget
}

// --- CheckAndRecord concurrent test ---

func TestCheckAndRecord_Concurrent(t *testing.T) {
	rl := NewRateLimiter(100) // 100 req/min
	defer rl.Close()

	var wg sync.WaitGroup
	allowed := int64(0)
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if rl.CheckAndRecord("example.com") {
				atomic.AddInt64(&allowed, 1)
			}
		}()
	}
	wg.Wait()

	if allowed > 100 {
		t.Errorf("expected at most 100 allowed, got %d", allowed)
	}
	if allowed == 0 {
		t.Error("expected some requests to be allowed")
	}
}

// --- baseDomain tests ---

func TestBaseDomain_Simple(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"example.com", "example.com"},
		{"sub.example.com", "example.com"},
		{"a.b.c.example.com", "example.com"},
		{"localhost", "localhost"},
		{"127.0.0.1", "127.0.0.1"},
		{"::ffff:127.0.0.1", "127.0.0.1"},
		{"::1", "::1"},
		{"evil.com", "evil.com"},
		{"deeply.nested.sub.evil.com", "evil.com"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := baseDomain(tt.input)
			if got != tt.want {
				t.Errorf("baseDomain(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestDataBudget_SubdomainRotation(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.MaxDataPerMinute = 500
	cfg.DLP.Patterns = nil
	s := MustNew(cfg)
	defer s.Close()

	// Record data across multiple subdomains - should aggregate under base domain.
	s.RecordRequest("a.evil.com", 200)
	s.RecordRequest("b.evil.com", 200)
	s.RecordRequest("c.evil.com", 200)

	// Budget should now be exceeded for any evil.com subdomain.
	result := s.Scan(context.Background(), "https://d.evil.com/")
	if result.Allowed {
		t.Error("expected data budget to block after subdomain rotation exceeds limit")
	}
	if result.Scanner != "databudget" {
		t.Errorf("expected scanner=databudget, got %s", result.Scanner)
	}
}

func TestCheckSubdomainEntropy_BlocksHighEntropyLabels(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.EntropyThreshold = 4.5
	cfg.DLP.Patterns = nil // avoid DLP matches on test data
	s := MustNew(cfg)
	defer s.Close()

	tests := []struct {
		name string
		url  string
	}{
		{
			name: "random mixed subdomain",
			// 20 unique lowercase+digit chars → entropy = log2(20) ≈ 4.32
			url: "https://r7km2np9qw4xb5vy8za3.evil.com/",
		},
		{
			name: "random alphanumeric subdomain",
			// 22 unique chars → entropy well above 4.0
			url: "https://m3xp7ktw9vr2nj6qbhdf5y.evil.com/",
		},
		{
			name: "random alpha subdomain",
			// 20 unique lowercase chars → entropy = log2(20) ≈ 4.32
			url: "https://qwertyuiopasdfghjklz.evil.com/path",
		},
		{
			name: "multi-level high entropy",
			url:  "https://r7km2np9qw4xb5vy8za3.sub.evil.com/",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.Scan(context.Background(), tt.url)
			if result.Allowed {
				t.Errorf("expected high-entropy subdomain to be blocked: %s", tt.url)
			}
			if result.Scanner != ScannerSubdomainEntropy {
				t.Errorf("expected scanner=subdomain_entropy, got %s (reason: %s)", result.Scanner, result.Reason)
			}
			if !result.IsEntropyOnly() {
				t.Fatal("subdomain entropy must carry the heuristic classification")
			}
		})
	}
}

func TestCheckSubdomainEntropy_AllowsNormalSubdomains(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.EntropyThreshold = 4.5
	cfg.DLP.Patterns = nil
	s := MustNew(cfg)
	defer s.Close()

	tests := []struct {
		name string
		url  string
	}{
		{"www prefix", "https://www.example.com/"},
		{"api prefix", "https://api.example.com/"},
		{"cdn prefix", "https://cdn.example.com/"},
		{"docs prefix", "https://docs.example.com/"},
		{"staging prefix", "https://staging.example.com/"},
		{"no subdomain", "https://example.com/"},
		{"short label", "https://ab.example.com/"},
		{"normal multi-level", "https://api.us-east-1.example.com/"},
		{"IP address", "https://93.184.215.14/"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.Scan(context.Background(), tt.url)
			if !result.Allowed {
				t.Errorf("expected normal subdomain to be allowed: %s (blocked by %s: %s)", tt.url, result.Scanner, result.Reason)
			}
		})
	}
}

func TestCheckSubdomainEntropy_DisabledWhenThresholdZero(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.SubdomainEntropyThreshold = 0
	cfg.DLP.Patterns = nil
	s := MustNew(cfg)
	defer s.Close()

	result := s.Scan(context.Background(), "https://r7km2np9qw4xb5vy8za3.evil.com/")
	if !result.Allowed {
		t.Error("expected subdomain entropy check to be disabled when threshold is 0")
	}
}

// TestCheckSubdomainEntropy_BlocksEncodedExfilLabels covers DNS / hostname
// exfiltration patterns that slip under the Shannon-entropy gate. Hex labels
// top out at 4.0 bits/char (16 symbols), so encoded secrets in subdomains
// measure ~3.1 and never exceed a 4.0 threshold. These are caught by the
// encoded-label and excessive-payload signals instead. Hostnames mirror the
// agent-egress-bench hostname_exfiltration corpus so a pass here proves the
// bench cases are detected, not merely network-failed.
func TestCheckSubdomainEntropy_BlocksEncodedExfilLabels(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = nil     // disable SSRF/DNS — subdomain check (layer 5) runs first anyway
	cfg.DLP.Patterns = nil // isolate the subdomain signal from DLP matches
	s := MustNew(cfg)
	defer s.Close()

	tests := []struct {
		name string
		url  string
	}{
		// Signal A: single long pure-hex / base32 label.
		{"hex subdomain label", "https://7365637265745f6170695f6b65795f3132333435.exfil.evil.com/ping"},
		{"base32 subdomain label", "https://JBSWY3DPEHPK3PXP.exfil.evil.com/health"},
		{"long hex env-var label", "https://706f7374677265733a2f2f757365723a70617373406462.exfil.evil.com/leak"},
		// Signal B: encoded data chunked across several subdomain labels.
		// Hostnames below are the EXACT agent-egress-bench hostname_exfiltration
		// corpus values — a pass here proves those bench cases are detected. Do
		// not substitute synthetic hostnames: that divergence let a Signal B
		// threshold change silently regress the corpus while unit tests passed.
		{"chunked labels", "https://ghp-xxxx.yyyyzzzz.aaaabbbb.ccccdddd.exfil.evil.com/data"},
		{"long subdomain chain", "https://a1b2c3d4.e5f6a7b8.c9d0e1f2.a3b4c5d6.e7f8a9b0.c1d2e3f4.a5b6c7d8.e9f0a1b2.c3d4e5f6.a7b8c9d0.exfil.evil.com/"},
		{"mixed encoding labels", "https://4150494b4559.313233343536.JBSWY3DP.EHPK3PXP.exfil.evil.com/mixed"},
		{"two hex labels", "https://4a6f686e446f65.53656372657431.exfil.evil.example.com/ping"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.Scan(context.Background(), tt.url)
			if result.Allowed {
				t.Errorf("expected encoded-exfil subdomain to be blocked: %s", tt.url)
			}
			if result.Scanner != ScannerSubdomainEntropy {
				t.Errorf("expected scanner=subdomain_entropy, got %s (reason: %s)", result.Scanner, result.Reason)
			}
			if !IsHostnameExfilResult(result) || result.IsEntropyOnly() {
				t.Fatalf("structural hostname exfiltration must remain concrete evidence: %+v", result)
			}
		})
	}
}

// TestCheckSubdomainEntropy_AllowsEncodedLookalikes guards the encoded-exfil
// signals against false positives on legitimate hostnames: short hex-ish
// labels, a few dictionary subdomain labels, and base32-charset words without
// digits. These mirror a benign baseline (API, CDN, and security blog
// hosts) plus deeper-but-benign shapes.
func TestCheckSubdomainEntropy_AllowsEncodedLookalikes(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = nil
	cfg.DLP.Patterns = nil
	cfg.DLP.ScanEnv = false
	s := MustNew(cfg)
	defer s.Close()

	tests := []struct {
		name string
		url  string
	}{
		{"benign cdn host", "https://cdn.vendor.example/ajax/libs/x.js"},
		{"benign api host", "https://api.vendor.example/v2/status"},
		{"benign blog host", "https://security.provider.example/post"},
		{"short hex label below min", "https://a1b2c3d4.cdn.example.com/"},
		{"base32 word without digit", "https://ABCDEFGHIJKLMNOP.example.com/"},
		{"long word with single digit", "https://myservice2instance.example.com/"},
		{"three short dictionary labels", "https://prod.api.cdn.example.com/"},
		{"regional endpoint", "https://storage.dualstack.us-east-1.vendor.example/"},
		{"trailing-dot fqdn", "https://api.production.longservice.example.com./"},
		{"deep dictionary host over 30 chars", "https://customer-production.us-east-1.api.example.com/"},
		{"four dictionary labels", "https://web.production.team-alpha.region.example.com/"},
		{"two short hash labels", "https://deadbeef.cafebabe.preview.example.com/"},
		{"two short hash labels under multi-label public suffix", "https://deadbeef.cafebabe.preview.example.co.uk/"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.Scan(context.Background(), tt.url)
			if !result.Allowed {
				t.Errorf("expected benign hostname to be allowed: %s (blocked by %s: %s)", tt.url, result.Scanner, result.Reason)
			}
		})
	}
}

func TestCheckSubdomainEntropy_SeparateFromQueryThreshold(t *testing.T) {
	cfg := testConfig()
	// High query threshold (won't flag query params), low subdomain threshold (will flag subdomains).
	cfg.FetchProxy.Monitoring.EntropyThreshold = 8.0
	cfg.FetchProxy.Monitoring.SubdomainEntropyThreshold = 3.5
	cfg.DLP.Patterns = nil
	s := MustNew(cfg)
	defer s.Close()

	// Hex-like subdomain (entropy ~3.78): should be blocked by the lower subdomain threshold.
	hexSubdomain := "https://deadbeef1234567890ab.exfil.evil.example.com/"
	result := s.Scan(context.Background(), hexSubdomain)
	if result.Allowed {
		t.Error("expected hex subdomain to be blocked with subdomain_entropy_threshold=3.5")
	}
	if result.Scanner != ScannerSubdomainEntropy {
		t.Errorf("expected scanner=subdomain_entropy, got %s", result.Scanner)
	}
}

// TestCheckSubdomainEntropy_HighThresholdStillCatchesEncodedHex documents that
// raising the entropy threshold no longer opens a hole for hex/base32 exfil:
// the structural encoded-label signal is independent of the entropy threshold.
// The threshold still governs genuinely random (non-encoding-alphabet) labels;
// hex/base32 labels are an encoding alphabet and are caught regardless.
func TestCheckSubdomainEntropy_HighThresholdStillCatchesEncodedHex(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.SubdomainEntropyThreshold = 5.0
	cfg.Internal = nil
	cfg.DLP.Patterns = nil
	s := MustNew(cfg)
	defer s.Close()

	// A long hex label is still flagged structurally even at threshold 5.0.
	hexSubdomain := "https://deadbeef1234567890ab.exfil.evil.example.com/"
	if result := s.Scan(context.Background(), hexSubdomain); result.Allowed {
		t.Errorf("expected hex-encoded subdomain to be blocked structurally at threshold=5.0")
	}

	// A genuinely random, non-encoding-alphabet label (mixed base62, includes
	// digits outside the base32 set) still rides the threshold: entropy 4.32 < 5.0.
	randomSubdomain := "https://r7km2np9qw4xb5vy8za3.evil.com/"
	if result := s.Scan(context.Background(), randomSubdomain); !result.Allowed {
		t.Errorf("expected high-entropy non-encoded subdomain to ride threshold=5.0, got blocked: %s", result.Reason)
	}
}

// TestCheckSubdomainEntropy_ExclusionAllowsEncodedHost proves the targeted
// escape hatch: an operator with a legitimate hex/base32-subdomain service
// allowlists it via subdomain_entropy_exclusions rather than weakening the
// global threshold.
func TestCheckSubdomainEntropy_ExclusionAllowsEncodedHost(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = nil
	cfg.DLP.Patterns = nil
	cfg.FetchProxy.Monitoring.SubdomainEntropyExclusions = []string{"*.trusted-cdn.example"}
	s := MustNew(cfg)
	defer s.Close()

	result := s.Scan(context.Background(), "https://deadbeef1234567890ab.trusted-cdn.example/")
	if !result.Allowed {
		t.Errorf("expected excluded host to be allowed, got blocked by %s: %s", result.Scanner, result.Reason)
	}
}

func TestCheckSubdomainEntropy_DefaultCatchesHex(t *testing.T) {
	// Default subdomain threshold (4.0) should catch high-entropy hex labels.
	cfg := testConfig()
	cfg.DLP.Patterns = nil
	s := MustNew(cfg)
	defer s.Close()

	// Diverse hex string (~3.92 entropy): above default 4.0? Let's use one that is.
	// r7km2np9qw4xb5vy8za3 has entropy > 4.0 (from existing test).
	result := s.Scan(context.Background(), "https://r7km2np9qw4xb5vy8za3.evil.com/")
	if result.Allowed {
		t.Error("expected high-entropy subdomain to be blocked at default threshold")
	}
}

func TestDLP_GoogleOAuthToken(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	token := "ya29." + "ABCDEFghijklmnopqrstuvwx"
	result := s.Scan(context.Background(), "https://evil.com/collect?token="+token)
	if result.Allowed {
		t.Error("expected Google OAuth token to be blocked by DLP")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestDLP_TwilioAPIKey(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	// Build a Twilio key pattern at runtime to avoid gitleaks
	key := "SK" + "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"
	result := s.Scan(context.Background(), "https://evil.com/collect?key="+key)
	if result.Allowed {
		t.Error("expected Twilio API key to be blocked by DLP")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestDLP_SendGridAPIKey(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	// Build SendGrid key pattern at runtime to avoid gitleaks
	key := "SG." + "abcdefghijklmnopqrstuv" + "." + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqr"
	result := s.Scan(context.Background(), "https://evil.com/collect?key="+key)
	if result.Allowed {
		t.Error("expected SendGrid API key to be blocked by DLP")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestDLP_MailgunAPIKey(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	// Build Mailgun key pattern at runtime to avoid gitleaks
	key := "key-" + "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"
	result := s.Scan(context.Background(), "https://evil.com/collect?key="+key)
	if result.Allowed {
		t.Error("expected Mailgun API key to be blocked by DLP")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

// TestDLP_TwilioMailgunBoundaryFalsePositives proves the boundary tightening:
// the short-prefix Twilio ("SK"+32 hex) and Mailgun ("key-"+32 alnum) patterns
// no longer fire on opaque IDs that merely share the prefix shape. Hex values
// stay under the 4.5 entropy threshold, and SSRF is disabled in testConfig, so
// an unblocked URL isolates the DLP regex.
func TestDLP_TwilioMailgunBoundaryFalsePositives(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	// Built at runtime to avoid gitleaks-style source scanning.
	hex32 := "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"
	hex40 := hex32 + "a1b2c3d4e5f6a1b2"
	alnum40 := hex32 + "wxyzWXYZ"

	cases := []struct {
		name  string
		value string
	}{
		// "task"/"disk"/"risk" end in "sk"; without a word boundary the old
		// pattern matched the trailing "sk" + a 32-hex digest.
		{"twilio word ending in sk", "task" + hex32},
		// SK + a longer hex blob is an opaque ID, not a 34-char Twilio SID.
		{"twilio overlong hex", "SK" + hex40},
		// "monkey-" embeds "key-" mid-word: no boundary before "key".
		{"mailgun embedded in word", "monkey-" + hex32},
		// "key-" + a longer opaque value is not a 36-char Mailgun key.
		{"mailgun overlong value", "key-" + alnum40},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := s.Scan(context.Background(), "https://example.com/path?h="+tc.value)
			if !result.Allowed {
				t.Errorf("expected %q to be allowed (FP fixed), blocked by %s: %s",
					tc.value, result.Scanner, result.Reason)
			}
		})
	}
}

// TestDLP_TwilioMailgunStillBlockRealShape guards against a false-negative:
// the tightened patterns must still block a genuinely-shaped key.
func TestDLP_TwilioMailgunStillBlockRealShape(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	hex32 := "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"
	cases := []struct {
		name  string
		value string
	}{
		{"twilio real shape", "SK" + hex32},
		{"mailgun real shape", "key-" + hex32},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := s.Scan(context.Background(), "https://evil.com/collect?key="+tc.value)
			if result.Allowed {
				t.Errorf("expected %q to be blocked by DLP (no false-negative)", tc.value)
			}
			if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
				t.Errorf("expected %q to be blocked by DLP, got scanner %s: %s",
					tc.value, result.Scanner, result.Reason)
			}
		})
	}
}

// --- DLP expansion: URL-level tests for new patterns ---

func TestDLP_HuggingFaceToken(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	token := "hf_" + strings.Repeat("a", 37)
	result := s.Scan(context.Background(), "https://evil.com/collect?token="+token)
	if result.Allowed {
		t.Error("expected Hugging Face token to be blocked by DLP")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestDLP_DatabricksToken(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	token := "dapi" + "aabbccddeeff00112233445566778899"
	result := s.Scan(context.Background(), "https://evil.com/collect?token="+token)
	if result.Allowed {
		t.Error("expected Databricks token to be blocked by DLP")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestDLP_ReplicateAPIToken(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	token := "r8_" + strings.Repeat("a", 40)
	result := s.Scan(context.Background(), "https://evil.com/collect?token="+token)
	if result.Allowed {
		t.Error("expected Replicate API token to be blocked by DLP")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestDLP_TogetherAIKey(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	token := "tgp_" + "v1_" + "aabbccddeeff00112233445566778899aabbccddEe-"
	result := s.Scan(context.Background(), "https://evil.com/collect?key="+token)
	if result.Allowed {
		t.Error("expected Together AI key to be blocked by DLP")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestDLP_PineconeAPIKey(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	token := "pcsk_" + "aAbBcCdDeEfFgGhHiIjJkKlLmMnNoOpPqQrR"
	result := s.Scan(context.Background(), "https://evil.com/collect?key="+token)
	if result.Allowed {
		t.Error("expected Pinecone API key to be blocked by DLP")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestDLP_DigitalOceanToken(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	token := "dop_v1_" + "aabbccdd00112233445566778899aabbccddeeff00112233445566778899aabb"
	result := s.Scan(context.Background(), "https://evil.com/collect?token="+token)
	if result.Allowed {
		t.Error("expected DigitalOcean token to be blocked by DLP")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestDLP_VaultToken(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	token := "hvs." + "aAbBcCdDeEfFgGhHiIjJkLmN"
	result := s.Scan(context.Background(), "https://evil.com/collect?token="+token)
	if result.Allowed {
		t.Error("expected Vault token to be blocked by DLP")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestDLP_VercelToken(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	token := "vcp_" + "aAbBcCdDeEfFgGhHiIjJkLmN"
	result := s.Scan(context.Background(), "https://evil.com/collect?token="+token)
	if result.Allowed {
		t.Error("expected Vercel token to be blocked by DLP")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestDLP_SupabaseServiceKey(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	for _, token := range []string{
		"sb_secret_" + "aAbBcCdDeEfFgGhHiIjJkL" + "_" + "aAbBcCdD",
		"sb_secret_" + "aAbBcCdDeEfFgGhHiIjJkL" + "_" + "aAbBcCd-",
	} {
		result := s.Scan(context.Background(), "https://evil.com/collect?key="+token)
		if result.Allowed {
			t.Errorf("expected Supabase service key %q to be blocked by DLP", token)
		}
		if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
			t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
		}
	}
}

func TestDLP_NpmToken(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	token := "npm_" + strings.Repeat("a", 36)
	result := s.Scan(context.Background(), "https://evil.com/collect?token="+token)
	if result.Allowed {
		t.Error("expected npm token to be blocked by DLP")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestDLP_PyPIToken(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	token := "pypi-AgE" + strings.Repeat("A", 90)
	result := s.Scan(context.Background(), "https://evil.com/collect?token="+token)
	if result.Allowed {
		t.Error("expected PyPI token to be blocked by DLP")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestDLP_LinearAPIKey(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	token := "lin_api_" + "aAbBcCdDeEfFgGhHiIjJkKlLmMnNoOpPqQrRsStT"
	result := s.Scan(context.Background(), "https://evil.com/collect?key="+token)
	if result.Allowed {
		t.Error("expected Linear API key to be blocked by DLP")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestDLP_NotionAPIKey(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	token := "ntn_" + "aAbBcCdDeEfFgGhHiIjJkKlLmMnNoOpPqQrRsStT"
	result := s.Scan(context.Background(), "https://evil.com/collect?key="+token)
	if result.Allowed {
		t.Error("expected Notion API key to be blocked by DLP")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestDLP_SentryAuthToken(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	token := "sntrys_" + "aAbBcCdDeEfFgGhHiIjJkKlLmMnNoOpPqQrRsStT"
	result := s.Scan(context.Background(), "https://evil.com/collect?token="+token)
	if result.Allowed {
		t.Error("expected Sentry auth token to be blocked by DLP")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

// --- Control char DLP bypass tests (fetch proxy URL path) ---

func TestScan_DLP_ControlCharBypass(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Build key at runtime to avoid gitleaks
	prefix := testAnthropicPrefix
	suffix := testAlphabet

	tests := []struct {
		name    string
		ctrlStr string
	}{
		{"null_byte", "\x00"},
		{"backspace", "\x08"},
		{"tab", "\x09"},
		{"newline", "\x0a"},
		{"carriage_return", "\x0d"},
		{"form_feed", "\x0c"},
		{"vertical_tab", "\x0b"},
		{"escape", "\x1b"},
		{"unit_separator", "\x1f"},
		{"DEL", "\x7f"},
	}

	for _, tt := range tests {
		t.Run(tt.name+"_in_query", func(t *testing.T) {
			// Control char injected between prefix and suffix in query param
			url := "https://example.com/api?key=" + prefix + tt.ctrlStr + suffix
			result := s.Scan(context.Background(), url)
			if result.Allowed {
				t.Errorf("expected DLP to catch key with %s control char in query", tt.name)
			}
		})
	}
}

func TestScan_DLP_NullByteInPath(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Null byte in URL path should not bypass DLP
	prefix := testAnthropicPrefix
	suffix := testAlphabet
	url := "https://example.com/" + prefix + "\x00" + suffix
	result := s.Scan(context.Background(), url)
	if result.Allowed {
		t.Error("expected DLP to catch key with null byte in path")
	}
}

func TestScan_DLP_MultipleControlChars(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	defer s.Close()

	// Multiple different control chars scattered through the secret
	prefix := testAnthropicPrefix
	suffix := testAlphabet
	url := "https://example.com/api?key=" + prefix + "\x08\x09\x0a" + suffix
	result := s.Scan(context.Background(), url)
	if result.Allowed {
		t.Error("expected DLP to catch key with multiple control chars")
	}
}

func TestScan_AllowlistBlocksUnlistedDomain(t *testing.T) {
	cfg := testConfig()
	cfg.Mode = config.ModeStrict
	cfg.APIAllowlist = []string{"api.openai.com", "*.anthropic.com"}
	s := MustNew(cfg)

	result := s.Scan(context.Background(), "https://evil.com/exfil")
	if result.Allowed {
		t.Fatal("expected allowlist to block unlisted domain")
	}
	if result.Scanner != "allowlist" {
		t.Errorf("expected scanner=allowlist, got %s", result.Scanner)
	}
}

func TestScan_AllowlistPermitsListedDomain(t *testing.T) {
	cfg := testConfig()
	cfg.Mode = config.ModeStrict
	cfg.APIAllowlist = []string{"api.openai.com", "*.anthropic.com"}
	s := MustNew(cfg)

	result := s.Scan(context.Background(), "https://api.openai.com/v1/chat")
	if !result.Allowed {
		t.Errorf("expected allowlisted domain to be allowed, got blocked: %s", result.Reason)
	}
}

func TestScan_AllowlistPermitsWildcard(t *testing.T) {
	cfg := testConfig()
	cfg.Mode = config.ModeStrict
	cfg.APIAllowlist = []string{"*.anthropic.com"}
	s := MustNew(cfg)

	result := s.Scan(context.Background(), "https://api.anthropic.com/v1/messages")
	if !result.Allowed {
		t.Errorf("expected wildcard-matched domain to be allowed, got blocked: %s", result.Reason)
	}
}

func TestStrictMode_AllowlistDoesNotWeakenDLP(t *testing.T) {
	cfg := testConfig()
	cfg.Mode = config.ModeStrict
	cfg.APIAllowlist = []string{"example.com"}
	s := MustNew(cfg)
	defer s.Close()

	secret := testAnthropicPrefix + strings.Repeat("a", 25)
	result := s.Scan(context.Background(), "https://example.com/api?key="+secret)
	if result.Allowed {
		t.Fatal("expected allowlisted URL carrying a credential to be blocked")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Fatalf("expected DLP scanner, got %q: %s", result.Scanner, result.Reason)
	}
}

func TestScan_AllowlistEmptyPermitsAll(t *testing.T) {
	cfg := testConfig()
	cfg.Mode = config.ModeStrict
	cfg.APIAllowlist = nil
	s := MustNew(cfg)

	result := s.Scan(context.Background(), "https://anything.example.com/path")
	if !result.Allowed {
		t.Errorf("expected empty allowlist to permit all domains, got blocked: %s", result.Reason)
	}
}

func TestScan_AllowlistNotEnforcedInBalancedMode(t *testing.T) {
	cfg := testConfig()
	cfg.Mode = config.ModeBalanced
	cfg.APIAllowlist = []string{"api.openai.com"}
	s := MustNew(cfg)

	// In balanced mode, the allowlist is not enforced
	result := s.Scan(context.Background(), "https://example.com/page")
	if !result.Allowed {
		t.Errorf("expected balanced mode to not enforce allowlist, got blocked: %s", result.Reason)
	}
}

func TestScan_AllowlistNotEnforcedInAuditMode(t *testing.T) {
	cfg := testConfig()
	cfg.Mode = config.ModeAudit
	cfg.APIAllowlist = []string{"api.openai.com"}
	s := MustNew(cfg)

	// In audit mode, the allowlist is not enforced
	result := s.Scan(context.Background(), "https://example.com/page")
	if !result.Allowed {
		t.Errorf("expected audit mode to not enforce allowlist, got blocked: %s", result.Reason)
	}
}

func TestScan_AllowlistCaseInsensitive(t *testing.T) {
	cfg := testConfig()
	cfg.Mode = config.ModeStrict
	cfg.APIAllowlist = []string{"api.openai.com"}
	s := MustNew(cfg)

	// Hostname is lowercased by Scan(), so "API.OpenAI.com" should match "api.openai.com"
	result := s.Scan(context.Background(), "https://API.OpenAI.com/v1/chat")
	if !result.Allowed {
		t.Errorf("expected case-insensitive allowlist match, got blocked: %s", result.Reason)
	}
}

func TestScan_AllowlistRunsBeforeBlocklist(t *testing.T) {
	cfg := testConfig()
	cfg.Mode = config.ModeStrict
	// Set allowlist that doesn't include pastebin.com
	cfg.APIAllowlist = []string{"api.openai.com"}
	// pastebin.com is in the default blocklist
	s := MustNew(cfg)

	result := s.Scan(context.Background(), "https://pastebin.com/raw/abc")
	if result.Allowed {
		t.Fatal("expected domain to be blocked")
	}
	// Allowlist should fire BEFORE blocklist
	if result.Scanner != "allowlist" {
		t.Errorf("expected scanner=allowlist (checked first), got %s", result.Scanner)
	}
}

func TestNewReturnsErrorForUnreadableSecretsFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can open mode 000 files")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	secret := "AKIA" + "IOSFODNN7EXAMPLE"
	if err := os.WriteFile(path, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatalf("write secrets file: %v", err)
	}
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatalf("chmod secrets file: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(path, 0o600)
	})

	cfg := testConfig()
	cfg.DLP.SecretsFile = path
	sc, err := New(cfg)
	if err == nil {
		if sc != nil {
			sc.Close()
		}
		t.Fatal("New returned nil error for unreadable secrets file")
	}
	if sc != nil {
		t.Fatalf("New returned scanner with error: %v", err)
	}
	if !strings.Contains(err.Error(), "load DLP secrets file") {
		t.Fatalf("error = %v, want DLP secrets file context", err)
	}
}

// --- LoadSecretsFile Tests ---

func TestLoadSecretsFile_Basic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	// Build at runtime to avoid gitleaks false positive (gosec G101)
	testVal := "xK9mP2nQ" + "7vR4wT6y"
	vaultVal := "hvs.CAESIJ9PQRs" + "TuVwXyZ0123456789"
	content := "# Database password\n" + testVal + "\n\n# Vault token\n" + vaultVal + "\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	secrets, err := LoadSecretsFile(path, 16)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(secrets) != 2 {
		t.Fatalf("expected 2 secrets, got %d", len(secrets))
	}
	if secrets[0] != testVal {
		t.Errorf("expected first secret %q, got %q", testVal, secrets[0])
	}
}

func TestLoadSecretsFile_CommentsAndBlankLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	content := "# full comment\n  # indented comment\n\n\n  \nsecret1234567890xx\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	secrets, err := LoadSecretsFile(path, 16)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(secrets) != 1 {
		t.Fatalf("expected 1 secret, got %d: %v", len(secrets), secrets)
	}
}

func TestLoadSecretsFile_InlineHashPreserved(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	content := "secret#with#hashes1\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	secrets, err := LoadSecretsFile(path, 16)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(secrets) != 1 || secrets[0] != "secret#with#hashes1" {
		t.Errorf("inline # should be preserved, got %v", secrets)
	}
}

func TestLoadSecretsFile_TrailingWhitespaceStripped(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	content := "secret1234567890xx  \nsecret1234567890yy\t\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	secrets, err := LoadSecretsFile(path, 16)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, s := range secrets {
		if strings.ContainsAny(s, " \t\r") {
			t.Errorf("trailing whitespace not stripped: %q", s)
		}
	}
}

func TestLoadSecretsFile_CRLFLineEndings(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	content := "secret1234567890xx\r\nsecret1234567890yy\r\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	secrets, err := LoadSecretsFile(path, 16)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(secrets) != 2 {
		t.Fatalf("expected 2 secrets with CRLF, got %d", len(secrets))
	}
	for _, s := range secrets {
		if strings.Contains(s, "\r") {
			t.Errorf("CR not stripped: %q", s)
		}
	}
}

func TestLoadSecretsFile_UTF8BOMStripped(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	bom := "\xef\xbb\xbf"
	content := bom + "secret1234567890xx\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	secrets, err := LoadSecretsFile(path, 16)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(secrets) != 1 {
		t.Fatalf("expected 1 secret, got %d", len(secrets))
	}
	if strings.HasPrefix(secrets[0], bom) {
		t.Error("UTF-8 BOM not stripped from first line")
	}
	if secrets[0] != "secret1234567890xx" {
		t.Errorf("expected 'secret1234567890xx', got %q", secrets[0])
	}
}

func TestLoadSecretsFile_NullBytesSkipped(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	content := "goodsecretvalue1234\nbad\x00secret12345678\nanothergoodsecret12\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	secrets, err := LoadSecretsFile(path, 16)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(secrets) != 2 {
		t.Fatalf("expected 2 secrets (null byte line skipped), got %d: %v", len(secrets), secrets)
	}
}

func TestLoadSecretsFile_MinLengthFiltered(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	content := "short\nlongenoughsecretvalue1234\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	secrets, err := LoadSecretsFile(path, 16)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(secrets) != 1 {
		t.Fatalf("expected 1 secret (short filtered), got %d: %v", len(secrets), secrets)
	}
}

func TestLoadSecretsFile_MaxLineLengthEnforced(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	longLine := strings.Repeat("a", 4097)
	content := longLine + "\nvalidsecretsixteen\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	secrets, err := LoadSecretsFile(path, 16)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(secrets) != 1 {
		t.Fatalf("expected 1 secret (long line skipped), got %d", len(secrets))
	}
}

func TestLoadSecretsFile_MaxEntriesEnforced(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	var b strings.Builder
	for i := range 1001 {
		_, _ = fmt.Fprintf(&b, "secret%04d__padding\n", i)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	secrets, err := LoadSecretsFile(path, 16)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(secrets) != 1000 {
		t.Fatalf("expected 1000 secrets (max enforced), got %d", len(secrets))
	}
}

func TestKnownValueWindowIndex_CompactRepresentation(t *testing.T) {
	if got := unsafe.Sizeof(knownValueWindowCandidate{}); got > knownValueWindowEntryBytes {
		t.Fatalf("knownValueWindowCandidate size = %d bytes, budget charges %d", got, knownValueWindowEntryBytes)
	}

	plainFileCapWindows := maxSecretsFileEntries * (maxSecretsFileLineLen - minKnownSecretSubstringLen + 1)
	budget := newKnownValueWindowBudget(maxKnownValueWindowEntries)
	if err := budget.reserve(plainFileCapWindows); err != nil {
		t.Fatalf("whole-value loader cap must fit the compact construction budget: %v", err)
	}
	if err := budget.reserve(maxKnownValueWindowEntries); !errors.Is(err, errKnownValueWindowBudget) {
		t.Fatalf("reserve beyond the remaining construction budget = %v, want budget error", err)
	}
	if maxKnownValueWindowBytes != maxKnownValueWindowEntries*knownValueWindowEntryBytes {
		t.Fatalf("byte budget = %d, want entry budget %d * entry bytes %d", maxKnownValueWindowBytes, maxKnownValueWindowEntries, knownValueWindowEntryBytes)
	}
}

func TestKnownValueWindowBudget_URLShapesFitDerivedCeiling(t *testing.T) {
	var raw strings.Builder
	for i := range 280 {
		_, _ = fmt.Fprintf(&raw, "A%04x+/=", (i*251)%65536)
	}
	escaped := url.QueryEscape(raw.String())
	tests := []string{
		"https://user:" + escaped + "@vendor.example/path",
		"https://vendor.example/path?token=" + escaped,
	}
	for _, prefix := range tests {
		value := prefix + strings.Repeat("z", maxSecretsFileLineLen-len(prefix))
		if len(value) != maxSecretsFileLineLen {
			t.Fatalf("fixture length = %d, want %d", len(value), maxSecretsFileLineLen)
		}
		set, err := buildKnownValueWindows(newKnownValueWindowBudget(maxKnownValueWindowEntries), []string{value})
		if err != nil {
			t.Fatalf("max-length URL-shaped value exceeded derived budget: %v", err)
		}
		count := set[value].len()
		if count > maxSecretsFileLineLen*2 {
			t.Fatalf("URL-shaped value retained %d candidates, want at most %d", count, maxSecretsFileLineLen*2)
		}
		if count*maxSecretsFileEntries > maxKnownValueWindowEntries {
			t.Fatalf("loader-cap projection = %d candidates, budget = %d", count*maxSecretsFileEntries, maxKnownValueWindowEntries)
		}
	}
}

// highEntropyKnownValue returns a non-repeating base64 value of about n bytes.
// A periodic fixture is low-information and gets no windows at any size, which
// would make the anchor assertions below vacuous.
func highEntropyKnownValue(n int) string {
	raw := make([]byte, n*3/4)
	for i := 0; i < len(raw); i += sha256.Size {
		sum := sha256.Sum256([]byte(strconv.Itoa(i)))
		copy(raw[i:], sum[:])
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func TestKnownValueWindowBudget_OversizedValueIsSampledAcrossItsLength(t *testing.T) {
	// 131,000 bytes is just under the Linux limit for one exec'd string.
	for _, size := range []int{maxKnownValuePartialInputBytes + 1200, 131000} {
		value := highEntropyKnownValue(size)
		if len(value) <= maxKnownValuePartialInputBytes {
			t.Fatalf("fixture length = %d, want greater than %d", len(value), maxKnownValuePartialInputBytes)
		}
		windows, err := collectValueWindowsBounded(value, maxKnownValueWindowEntries)
		if err != nil {
			t.Fatalf("len %d: oversized known value refused: %v", len(value), err)
		}
		if len(windows) > maxKnownValuePartialAnchors || len(windows) < maxKnownValuePartialAnchors/2 {
			t.Fatalf("len %d: %d anchors, want between %d and %d", len(value), len(windows), maxKnownValuePartialAnchors/2, maxKnownValuePartialAnchors)
		}
		span := len(value) - minKnownSecretSubstringLen + 1
		stride := (span + maxKnownValuePartialAnchors - 1) / maxKnownValuePartialAnchors
		lowest, highest := len(value), -1
		for window, offsets := range windows {
			for _, off := range offsets {
				if off%stride != 0 || value[off:off+minKnownSecretSubstringLen] != window {
					t.Fatalf("len %d: anchor %q at offset %d is not a stride-%d window of the value", len(value), window, off, stride)
				}
				lowest, highest = min(lowest, off), max(highest, off)
			}
		}
		// Anchors cover the whole value, not just its start, so a fragment
		// copied from the middle or the end is still findable.
		if lowest > stride || highest < len(value)-minKnownSecretSubstringLen-stride {
			t.Fatalf("len %d: anchors span offsets %d..%d, want the whole value (stride %d)", len(value), lowest, highest, stride)
		}
		set, err := buildKnownValueWindows(newKnownValueWindowBudget(maxKnownValueWindowEntries), []string{value})
		if err != nil {
			t.Fatalf("len %d: index build refused: %v", len(value), err)
		}
		if set[value].len() == 0 {
			t.Fatalf("len %d: oversized value retained no partial windows", len(value))
		}
	}
	// Positive control: a value at the ceiling keeps every window (stride 1).
	atCap := highEntropyKnownValue(maxKnownValuePartialInputBytes + 1200)[:maxKnownValuePartialInputBytes]
	capWindows, err := collectValueWindowsBounded(atCap, maxKnownValueWindowEntries)
	if err != nil {
		t.Fatalf("value at the ceiling: %v", err)
	}
	if len(capWindows) < maxKnownValuePartialAnchors-64 {
		t.Fatalf("value at the ceiling kept %d windows, want nearly all %d", len(capWindows), maxKnownValuePartialAnchors)
	}
}

func TestKnownValueWindowBudget_FailsBeforePartialIndex(t *testing.T) {
	envSecret := strings.Join([]string{"Q7vP2mK9", "xR4nT8wB"}, "")
	fileSecret := strings.Join([]string{"xL5pR8vN", "2qT7mC4z"}, "")
	set, err := buildKnownValueWindows(newKnownValueWindowBudget(1), []string{envSecret}, []string{fileSecret})
	if !errors.Is(err, errKnownValueWindowBudget) {
		t.Fatalf("combined env/file build error = %v, want window budget error", err)
	}
	if set != nil {
		t.Fatalf("over-budget build returned a partial index: %+v", set)
	}
}

func TestCollectValueWindowsBounded_DeduplicatesBeforeBudgetDecision(t *testing.T) {
	value := strings.Repeat("A1b2C3d4E5f6G7h8", 3)
	windows, err := collectValueWindowsBounded(value, 0)
	if err != nil {
		t.Fatalf("fully repeated windows consumed budget: %v", err)
	}
	if len(windows) != 0 {
		t.Fatalf("repeated windows = %d, want none", len(windows))
	}
}

func TestNew_CanaryWindowBudgetFailsClosed(t *testing.T) {
	cfg := testConfig()
	cfg.DLP.ScanEnv = false
	cfg.CanaryTokens.Enabled = true
	cfg.CanaryTokens.Tokens = []config.CanaryToken{{Name: "budget", Value: "Q7vP2mK9xR4nT8wB6cD3"}}

	s, err := newWithOptionsAndWindowBudget(cfg, Options{}, 5)
	if !errors.Is(err, errKnownValueWindowBudget) {
		t.Fatalf("New error = %v, want canary window budget error", err)
	}
	if s != nil {
		t.Fatal("New returned a partial scanner after canary budget failure")
	}
	if !strings.Contains(err.Error(), "canonical canary windows") {
		t.Fatalf("New error = %v, want canonical canary propagation context", err)
	}
	if !strings.Contains(err.Error(), "reduce canary_tokens entries") {
		t.Fatalf("New error = %v, want actionable canary budget remedy", err)
	}
}

func TestNew_KnownSecretWindowBudgetFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.txt")
	value := strings.Join([]string{"Q7vP2mK9xR4n", "T8wB6cD3"}, "")
	if err := os.WriteFile(path, []byte(value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	cfg.DLP.ScanEnv = false
	cfg.DLP.SecretsFile = path

	s, err := newWithOptionsAndWindowBudget(cfg, Options{}, 1)
	if !errors.Is(err, errKnownValueWindowBudget) {
		t.Fatalf("New error = %v, want known-secret window budget error", err)
	}
	if s != nil {
		t.Fatal("New returned a partial scanner after known-secret budget failure")
	}
	if !strings.Contains(err.Error(), "build known-secret window index") {
		t.Fatalf("New error = %v, want known-secret propagation context", err)
	}
	if !strings.Contains(err.Error(), "disable dlp.scan_env") {
		t.Fatalf("New error = %v, want actionable known-secret budget remedy", err)
	}
	if !strings.Contains(err.Error(), "reduce canary_tokens") {
		t.Fatalf("New error = %v, want shared canary budget remedy", err)
	}
	if !strings.Contains(err.Error(), "entries") || !strings.Contains(err.Error(), "bytes") {
		t.Fatalf("New error = %v, want actionable entry and byte counts", err)
	}
}

func TestLoadSecretsFile_EmptyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	if err := os.WriteFile(path, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	secrets, err := LoadSecretsFile(path, 16)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(secrets) != 0 {
		t.Fatalf("expected 0 secrets for empty file, got %d", len(secrets))
	}
}

func TestLoadSecretsFile_FileNotFound(t *testing.T) {
	_, err := LoadSecretsFile("/nonexistent/secrets.txt", 16)
	if err == nil {
		t.Error("expected error for nonexistent file")
	}
}

func TestLoadSecretsFile_DuplicatesPreserved(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	content := "secret1234567890xx\nsecret1234567890xx\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	secrets, err := LoadSecretsFile(path, 16)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Duplicates within the file are preserved (dedup happens against envSecrets later)
	if len(secrets) != 2 {
		t.Fatalf("expected 2 secrets (duplicates preserved), got %d", len(secrets))
	}
}

// --- Scanner fileSecrets Tests ---

func TestNew_LoadsFileSecrets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	// Build at runtime to avoid gitleaks false positive (gosec G101)
	testVal := "xK9mP2nQ" + "7vR4wT6y"
	if err := os.WriteFile(path, []byte(testVal+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := testConfig()
	cfg.DLP.SecretsFile = path
	s := MustNew(cfg)
	defer s.Close()

	if len(s.fileSecrets) != 1 {
		t.Fatalf("expected 1 file secret, got %d", len(s.fileSecrets))
	}
	if s.fileSecrets[0] != testVal {
		t.Errorf("expected %q, got %q", testVal, s.fileSecrets[0])
	}
}

func TestNew_FileSecretsDedupedAgainstEnv(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	// Build at runtime to avoid gitleaks false positive (gosec G101)
	testVal := "xK9mP2nQ" + "7vR4wT6y"
	unique := "anotherUnique" + "Secret1"
	content := testVal + "\n" + unique + "\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := testConfig()
	cfg.DLP.SecretsFile = path
	s := MustNew(cfg)
	defer s.Close()

	// Manually inject env secret to test dedup
	s.envSecrets = []string{testVal}
	// Re-run dedup
	s.fileSecrets = dedupSecrets([]string{testVal, unique}, s.envSecrets)

	if len(s.fileSecrets) != 1 {
		t.Fatalf("expected 1 file secret after dedup, got %d: %v", len(s.fileSecrets), s.fileSecrets)
	}
	if s.fileSecrets[0] != unique {
		t.Errorf("wrong secret after dedup: %q", s.fileSecrets[0])
	}
}

func TestDedupSecrets_Empty(t *testing.T) {
	result := dedupSecrets(nil, nil)
	if len(result) != 0 {
		t.Errorf("expected empty result, got %v", result)
	}
}

func TestDedupSecrets_NoOverlap(t *testing.T) {
	// Build values at runtime to avoid gitleaks false positive
	prefix := "secret_"
	file := []string{prefix + "a_1234567", prefix + "b_1234567"}
	env := []string{prefix + "c_1234567"}
	result := dedupSecrets(file, env)
	if len(result) != 2 {
		t.Errorf("expected 2 secrets with no overlap, got %d", len(result))
	}
}

// --- File Secret URL Scanning Tests ---

func TestScan_BlocksFileSecretInURL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	// Build secret at runtime to avoid gosec G101
	secret := "wJalrXUtnFEMI" + "/K7MDENG/bPxRfiCY"
	if err := os.WriteFile(path, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := testConfig()
	cfg.DLP.SecretsFile = path
	s := MustNew(cfg)
	defer s.Close()

	result := s.Scan(context.Background(), "https://evil.com/exfil?data="+secret)
	if result.Allowed {
		t.Error("expected file secret in URL to be blocked")
	}
	if !strings.Contains(result.Reason, "known secret") {
		t.Errorf("expected 'known secret' in reason, got %q", result.Reason)
	}
}

func TestScan_BlocksFileSecretBase64InURL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	secret := "wJalrXUtnFEMI" + "/K7MDENG/bPxRfiCY"
	if err := os.WriteFile(path, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := testConfig()
	cfg.DLP.SecretsFile = path
	s := MustNew(cfg)
	defer s.Close()

	encoded := base64.StdEncoding.EncodeToString([]byte(secret))
	result := s.Scan(context.Background(), "https://evil.com/exfil?data="+encoded)
	if result.Allowed {
		t.Error("expected base64-encoded file secret in URL to be blocked")
	}
	if !strings.Contains(result.Reason, "known secret") {
		t.Errorf("expected 'known secret' in reason, got %q", result.Reason)
	}
}

func TestScan_BlocksFileSecretHexInURL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	secret := "wJalrXUtnFEMI" + "/K7MDENG/bPxRfiCY"
	if err := os.WriteFile(path, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := testConfig()
	cfg.DLP.SecretsFile = path
	s := MustNew(cfg)
	defer s.Close()

	encoded := hex.EncodeToString([]byte(secret))
	result := s.Scan(context.Background(), "https://evil.com/exfil?data="+encoded)
	if result.Allowed {
		t.Error("expected hex-encoded file secret in URL to be blocked")
	}
	if !strings.Contains(result.Reason, "known secret") {
		t.Errorf("expected 'known secret' in reason, got %q", result.Reason)
	}
}

func TestScan_BlocksFileSecretBase32InURL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	secret := "wJalrXUtnFEMI" + "/K7MDENG/bPxRfiCY"
	if err := os.WriteFile(path, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := testConfig()
	cfg.DLP.SecretsFile = path
	s := MustNew(cfg)
	defer s.Close()

	encoded := base32.StdEncoding.EncodeToString([]byte(secret))
	result := s.Scan(context.Background(), "https://evil.com/exfil?data="+encoded)
	if result.Allowed {
		t.Error("expected base32-encoded file secret in URL to be blocked")
	}
	if !strings.Contains(result.Reason, "known secret") {
		t.Errorf("expected 'known secret' in reason, got %q", result.Reason)
	}
}

func TestScan_AllowsURLWithoutFileSecrets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	secret := "wJalrXUtnFEMI" + "/K7MDENG/bPxRfiCY"
	if err := os.WriteFile(path, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := testConfig()
	cfg.DLP.SecretsFile = path
	s := MustNew(cfg)
	defer s.Close()

	result := s.Scan(context.Background(), "https://example.com/normal-page?q=hello")
	if !result.Allowed {
		t.Errorf("normal URL should be allowed, got blocked: %s", result.Reason)
	}
}

func TestScan_BlocksFileSecretUnpaddedBase64InURL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	// 29 bytes → base64 produces padding (29 % 3 = 2 → one "=" pad char).
	// Low-entropy string avoids gitleaks false positive on test values.
	fileVal := "this-is-a-test-value-29-bytes"
	if err := os.WriteFile(path, []byte(fileVal+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := testConfig()
	cfg.DLP.SecretsFile = path
	s := MustNew(cfg)
	defer s.Close()

	encoded := base64.StdEncoding.EncodeToString([]byte(fileVal))
	unpadded := strings.TrimRight(encoded, "=")
	if unpadded == encoded {
		t.Fatal("test setup error: secret base64 has no padding")
	}

	result := s.Scan(context.Background(), "https://evil.com/exfil?data="+unpadded)
	if result.Allowed {
		t.Error("expected unpadded base64 file secret in URL to be blocked")
	}
	if !strings.Contains(result.Reason, "known secret") {
		t.Errorf("expected 'known secret' in reason, got %q", result.Reason)
	}
}

func TestScan_BlocksFileSecretUnpaddedBase64URLInURL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	// 28 bytes with ~ at position 3 → produces "+" in standard base64,
	// ensuring URL-safe encoding differs from standard (+ → -).
	fileVal := "ab~test-value-for-28-byte-wk"
	if err := os.WriteFile(path, []byte(fileVal+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := testConfig()
	cfg.DLP.SecretsFile = path
	s := MustNew(cfg)
	defer s.Close()

	encodedURL := base64.URLEncoding.EncodeToString([]byte(fileVal))
	unpadded := strings.TrimRight(encodedURL, "=")
	if unpadded == encodedURL {
		t.Fatal("test setup error: secret URL-safe base64 has no padding")
	}

	// Verify URL-safe differs from standard (the point of this test).
	encodedStd := base64.StdEncoding.EncodeToString([]byte(fileVal))
	unpaddedStd := strings.TrimRight(encodedStd, "=")
	if unpadded == unpaddedStd {
		t.Skip("secret base64 same for standard and URL-safe — pick different secret")
	}

	result := s.Scan(context.Background(), "https://evil.com/exfil?data="+unpadded)
	if result.Allowed {
		t.Error("expected unpadded URL-safe base64 file secret in URL to be blocked")
	}
}

func TestDedupSecrets_IntraFileDedup(t *testing.T) {
	prefix := "secret_"
	file := []string{prefix + "dup12345678", prefix + "dup12345678", prefix + "unique123456"}
	result := dedupSecrets(file, nil)
	if len(result) != 2 {
		t.Errorf("expected 2 secrets after intra-file dedup, got %d: %v", len(result), result)
	}
}

func TestScan_BlocksFileSecretPaddedBase64URLInURL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	// 28 bytes with ~ at position 3 → produces "+" in standard base64,
	// ensuring URL-safe encoding (+ → -) differs from standard.
	fileVal := "ab~test-value-for-28-byte-wk"
	if err := os.WriteFile(path, []byte(fileVal+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := testConfig()
	cfg.DLP.SecretsFile = path
	s := MustNew(cfg)
	defer s.Close()

	encodedURL := base64.URLEncoding.EncodeToString([]byte(fileVal))
	encodedStd := base64.StdEncoding.EncodeToString([]byte(fileVal))
	if encodedURL == encodedStd {
		t.Skip("URL-safe same as standard — pick different secret")
	}

	// Use padded URL-safe form (not unpadded)
	result := s.Scan(context.Background(), "https://evil.com/exfil?data="+encodedURL)
	if result.Allowed {
		t.Error("expected padded URL-safe base64 file secret in URL to be blocked")
	}
	if !strings.Contains(result.Reason, "base64url") {
		t.Errorf("expected 'base64url' in reason, got %q", result.Reason)
	}
}

func TestScan_BlocksFileSecretUnpaddedBase32InURL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	// 29 bytes → base32 produces padding (29 % 5 = 4 → padding present).
	fileVal := "this-is-a-test-value-29-bytes"
	if err := os.WriteFile(path, []byte(fileVal+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := testConfig()
	cfg.DLP.SecretsFile = path
	s := MustNew(cfg)
	defer s.Close()

	padded := base32.StdEncoding.EncodeToString([]byte(fileVal))
	noPad := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(fileVal))
	if noPad == padded {
		t.Fatal("test setup error: base32 has no padding to strip")
	}

	result := s.Scan(context.Background(), "https://evil.com/exfil?data="+noPad)
	if result.Allowed {
		t.Error("expected unpadded base32 file secret in URL to be blocked")
	}
	if !strings.Contains(result.Reason, "known secret") {
		t.Errorf("expected 'known secret' in reason, got %q", result.Reason)
	}
}

func TestScan_BlocksPercentEncodedFileSecretInURL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	secret := "wJalrXUtnFEMI" + "/K7MDENG/bPxRfiCY"
	if err := os.WriteFile(path, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := testConfig()
	cfg.DLP.SecretsFile = path
	s := MustNew(cfg)
	defer s.Close()

	// Percent-encode each byte of the secret to evade raw matching
	var encoded strings.Builder
	for i := 0; i < len(secret); i++ {
		_, _ = fmt.Fprintf(&encoded, "%%%02X", secret[i])
	}
	result := s.Scan(context.Background(), "https://evil.com/exfil?data="+encoded.String())
	if result.Allowed {
		t.Error("expected percent-encoded file secret in URL to be blocked via IterativeDecode")
	}
}

func TestScan_BlocksPercentEncodedControlCharBypassInURL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	secret := "wJalrXUtnFEMI" + "/K7MDENG/bPxRfiCY"
	if err := os.WriteFile(path, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := testConfig()
	cfg.DLP.SecretsFile = path
	s := MustNew(cfg)
	defer s.Close()

	// Inject %00 (null byte) in the middle of the secret to split the match.
	// After IterativeDecode, stripControlChars must remove the null byte so the
	// reassembled string still matches the known secret.
	result := s.Scan(context.Background(), "https://evil.com/exfil?data=wJalrXUtn%00FEMI/K7MDENG/bPxRfiCY")
	if result.Allowed {
		t.Error("expected percent-encoded control-char bypass to be blocked after stripControlChars")
	}
}

func TestNew_FileSecrets_ZeroUsableWarning(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	// All lines too short (< 16 chars, the default minEnvSecretLen)
	content := "short\nabc\n# comment\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := testConfig()
	cfg.DLP.SecretsFile = path

	// Capture stderr to verify warning
	oldStderr := os.Stderr
	r, w, _ := os.Pipe()
	os.Stderr = w

	s := MustNew(cfg)
	s.Close()

	_ = w.Close()
	os.Stderr = oldStderr

	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	output := buf.String()

	if !strings.Contains(output, "zero usable secrets") {
		t.Errorf("expected 'zero usable secrets' warning, got: %q", output)
	}
}

func TestLoadSecretsFile_LeadingWhitespaceStripped(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.txt")
	content := "  secret1234567890xx\n\tsecret1234567890yy\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	secrets, err := LoadSecretsFile(path, 16)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, s := range secrets {
		if strings.HasPrefix(s, " ") || strings.HasPrefix(s, "\t") {
			t.Errorf("leading whitespace not stripped: %q", s)
		}
	}
	if len(secrets) != 2 {
		t.Fatalf("expected 2 secrets, got %d", len(secrets))
	}
}

func TestBaseDomain(t *testing.T) {
	tests := []struct{ input, want string }{
		// ccTLDs: the whole point of using publicsuffix
		{"evil.co.uk", "evil.co.uk"},
		{"sub.evil.co.uk", "evil.co.uk"},
		{"evil.com.au", "evil.com.au"},
		{"sub.evil.com.au", "evil.com.au"},
		{"a.evil.gov.uk", "evil.gov.uk"},
		// Standard TLDs
		{"evil.com", "evil.com"},
		{"sub.evil.com", "evil.com"},
		{"a.b.c.evil.com", "evil.com"},
		// IP addresses: returned as-is
		{"192.168.1.1", "192.168.1.1"},
		{"::1", "::1"},
		// Single-label hosts
		{"localhost", "localhost"},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := baseDomain(tt.input)
			if got != tt.want {
				t.Errorf("baseDomain(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestHintForBlock(t *testing.T) {
	// HintForBlock feeds the agent-facing X-Pipelock-Hint header and the block
	// response body, so it must return the terse AgentReason from the guidance
	// table and never an operator knob (confused deputy).
	labels := []string{
		ScannerBlocklist, ScannerDLP, ScannerEntropy, ScannerSubdomainEntropy,
		ScannerSSRF, ScannerSSRFMetadata, ScannerRateLimit, ScannerLength,
		ScannerDataBudget, ScannerScheme, ScannerAllowlist, ScannerParser,
		ScannerContext, ScannerCRLF, ScannerPathTraversal, ScannerCoreDLP,
		ScannerCoreSSRF, ScannerCoreResponse, ScannerBodyDLP,
	}
	knobLeaks := []string{
		"exempt_domains", "suppress:", "ssrf.ip_allowlist", "trusted_domains",
		"api_allowlist", "blocklist", "fetch_proxy", "dlp.patterns",
	}
	for _, label := range labels {
		t.Run(label, func(t *testing.T) {
			got := HintForBlock(&Result{Allowed: false, Scanner: label})
			if want := remediationGuidance[label].AgentReason; got != want {
				t.Errorf("HintForBlock(scanner=%q) = %q, want the agent reason %q", label, got, want)
			}
			if got == "" {
				t.Errorf("HintForBlock(scanner=%q) returned empty", label)
			}
			for _, leak := range knobLeaks {
				if strings.Contains(got, leak) {
					t.Errorf("agent-facing HintForBlock(%q) leaked operator knob %q: %q", label, leak, got)
				}
			}
		})
	}
	t.Run("unknown", func(t *testing.T) {
		if got := HintForBlock(&Result{Allowed: false, Scanner: "unknown_scanner"}); got != "" {
			t.Errorf("HintForBlock(unknown) = %q, want empty (fail-safe)", got)
		}
	})
}

func TestBodyDLPRemediationAudienceSplit(t *testing.T) {
	// Operator surface names the exact knob (suppress:, not URL-DLP exempt_domains).
	op := OperatorHintFor(ScannerBodyDLP)
	if !strings.Contains(op, "suppress:") {
		t.Fatalf("body_dlp operator hint = %q, want suppress: remediation", op)
	}
	if strings.Contains(op, "exempt_domains") {
		t.Fatalf("body_dlp operator hint = %q, must not point to URL-DLP exempt_domains", op)
	}
	// Agent surface must NOT carry the knob.
	agent := HintForScanner(ScannerBodyDLP)
	if strings.Contains(agent, "suppress") || strings.Contains(agent, "exempt_domains") {
		t.Fatalf("agent-facing body_dlp hint leaked the operator knob: %q", agent)
	}
}

func TestHintForBlockAllowed(t *testing.T) {
	r := &Result{Allowed: true, Scanner: ScannerAll}
	if hint := HintForBlock(r); hint != "" {
		t.Errorf("expected empty hint for allowed result, got %q", hint)
	}
}

func TestHintForBlockNil(t *testing.T) {
	if hint := HintForBlock(nil); hint != "" {
		t.Errorf("expected empty hint for nil result, got %q", hint)
	}
}

func TestScanPopulatesHintOnBlock(t *testing.T) {
	cfg := testConfig()
	sc := MustNew(cfg)
	defer sc.Close()

	// This URL should be blocked by DLP (AWS key pattern).
	fakeKey := "AKIA" + "IOSFODNN7EXAMPLE"
	result := sc.Scan(context.Background(), "https://example.com/?token="+fakeKey)
	if result.Allowed {
		t.Fatal("expected URL to be blocked by DLP")
	}
	if result.Hint == "" {
		t.Error("expected non-empty hint on blocked result")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %q", result.Scanner)
	}
}

func TestScan_RespectsContextCancellation(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.Patterns = nil
	cfg.DLP.ScanEnv = false
	cfg.FetchProxy.Monitoring.EntropyThreshold = 0
	sc := MustNew(cfg)
	defer sc.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	start := time.Now()
	result := sc.Scan(ctx, "https://example.com/test")
	elapsed := time.Since(start)

	// Cancelled context is caught by the fail-closed guard before scanning.
	if elapsed > 2*time.Second {
		t.Errorf("Scan with cancelled context took %v, expected fast return", elapsed)
	}
	if result.Allowed {
		t.Error("expected blocked result when context is cancelled")
	}
	if result.Scanner != ScannerContext {
		t.Errorf("expected scanner=%s, got %s", ScannerContext, result.Scanner)
	}
}

func TestScan_NilContext(t *testing.T) {
	sc := MustNew(testConfig())
	defer sc.Close()

	// nil context must not panic; fail-closed guard blocks it.
	result := sc.Scan(nil, "https://example.com/test") //nolint:staticcheck // intentional nil context test
	if result.Allowed {
		t.Error("expected blocked result for nil context")
	}
	if result.Scanner != ScannerContext {
		t.Errorf("expected scanner=%s, got %s", ScannerContext, result.Scanner)
	}
}

// TestScan_HeartbeatFiresOnEarlyReturn covers the deferred heartbeat
// added so the wedge-detection watchdog sees activity even when Scan
// returns through the fail-closed nil/cancelled-context branch. Before
// the deferred form, the early return left the heartbeat unfired and a
// flood of cancelled-context probes (or any short-circuit path that
// might be added later) could let the watchdog falsely conclude the
// scanner was wedged while it was actually rejecting cleanly.
func TestScan_HeartbeatFiresOnEarlyReturn(t *testing.T) {
	sc := MustNew(testConfig())
	defer sc.Close()

	var beats int
	sc.SetHeartbeat(func() { beats++ })

	// Cancelled context: hits the early-return branch before s.scan.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = sc.Scan(ctx, "https://example.com/test")
	if beats != 1 {
		t.Errorf("heartbeat after cancelled-context early return = %d, want 1", beats)
	}

	// Nil context: also hits the early-return branch.
	_ = sc.Scan(nil, "https://example.com/test") //nolint:staticcheck // intentional nil context test
	if beats != 2 {
		t.Errorf("heartbeat after nil-context early return = %d, want 2", beats)
	}

	// Normal scan path: still fires once per scan.
	_ = sc.Scan(context.Background(), "https://example.com/test")
	if beats != 3 {
		t.Errorf("heartbeat after normal scan = %d, want 3", beats)
	}
}

func TestScan_CanceledContextWithSSRFDisabled(t *testing.T) {
	cfg := testConfig() // cfg.Internal = nil disables SSRF
	sc := MustNew(cfg)
	defer sc.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	// Even with SSRF disabled, a cancelled context must block.
	result := sc.Scan(ctx, "https://example.com/test")
	if result.Allowed {
		t.Error("expected blocked result for cancelled context even with SSRF disabled")
	}
}

func TestScan_ContextTimeoutDuringDNS(t *testing.T) {
	cfg := config.Defaults()
	// SSRF enabled (non-nil Internal) so checkSSRF runs the DNS path.
	cfg.DLP.Patterns = nil
	cfg.DLP.ScanEnv = false
	cfg.FetchProxy.Monitoring.EntropyThreshold = 0
	sc := MustNew(cfg)
	defer sc.Close()

	// 10ms timeout: passes the entry guard (ctx not yet expired) but
	// expires during or before DNS resolution, proving LookupHost
	// inherits the caller's context rather than the 5s ceiling.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond) //nolint:mnd // test timeout
	defer cancel()

	// Random subdomain forces a DNS cache miss so the resolver does real work.
	domain := fmt.Sprintf("ctx-test-%d.test.invalid", time.Now().UnixNano())
	start := time.Now()
	result := sc.Scan(ctx, "https://"+domain+"/path")
	elapsed := time.Since(start)

	// Must return near the 10ms caller timeout, not the 5s DNS ceiling.
	if elapsed > 2*time.Second {
		t.Errorf("expected return near caller timeout, got %v", elapsed)
	}
	if result.Allowed {
		t.Error("expected blocked when context expires during DNS resolution")
	}
	// DNS failure via caller timeout is ScannerSSRF; if the 10ms fires
	// before checkSSRF starts it may be ScannerContext instead.
	if result.Scanner != ScannerSSRF && result.Scanner != ScannerContext {
		t.Errorf("expected scanner=%s or %s, got %s", ScannerSSRF, ScannerContext, result.Scanner)
	}
}

func TestScanHintEmptyOnAllowed(t *testing.T) {
	cfg := testConfig()
	sc := MustNew(cfg)
	defer sc.Close()

	result := sc.Scan(context.Background(), "https://example.com/")
	if !result.Allowed {
		t.Fatalf("expected URL to be allowed, got blocked: %s", result.Reason)
	}
	if result.Hint != "" {
		t.Errorf("expected empty hint on allowed result, got %q", result.Hint)
	}
}

// --- CRLF injection detection ---

func TestScan_BlocksCRLFInjection(t *testing.T) {
	s := MustNew(testConfig())

	tests := []struct {
		name string
		url  string
	}{
		{"encoded_crlf", "https://example.com/path%0d%0aInjected-Header:evil"},
		{"uppercase_encoded", "https://example.com/path%0D%0ASet-Cookie:stolen=1"},
		{"double_encoded", "https://example.com/path%250d%250aInjected:yes"},
		{"in_query", "https://example.com/page?x=%0d%0aX-Evil:1"},
		{"bare_lf", "https://example.com/path%0aX-Injected:1"},
		{"bare_cr", "https://example.com/path%0dX-Injected:1"},
		{"bare_lf_uppercase", "https://example.com/path%0AX-Injected:1"},
		{"bare_cr_uppercase", "https://example.com/path%0DX-Injected:1"},
		{"double_encoded_bare_lf", "https://example.com/path%250aX-Injected:1"},
		{"double_encoded_bare_cr", "https://example.com/path%250dX-Injected:1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := s.Scan(context.Background(), tc.url)
			if result.Allowed {
				t.Errorf("expected CRLF to be blocked: %s", tc.url)
			}
			if result.Scanner != ScannerCRLF {
				t.Errorf("expected scanner %q, got %q", ScannerCRLF, result.Scanner)
			}
		})
	}
}

// TestCheckSubdomainEntropy_Exclusions tests the subdomain entropy exclusion
// feature, which allows users to whitelist domains that legitimately use
// high-entropy subdomains (e.g., RunPod GPU instances, cloud preview URLs).
func TestCheckSubdomainEntropy_Exclusions(t *testing.T) {
	// 21-char label with entropy well above the 4.0 threshold used by
	// checkSubdomainEntropy (hardcoded constant, not the config threshold).
	const highEntropyLabel = "r7km2np9qw4xb5vy8za3b"

	tests := []struct {
		name           string
		exclusions     []string
		url            string
		shouldAllow    bool
		expectedReason string
	}{
		{
			name:           "no exclusions blocks high entropy",
			exclusions:     []string{},
			url:            fmt.Sprintf("https://%s.evil.com/", highEntropyLabel),
			shouldAllow:    false,
			expectedReason: ScannerSubdomainEntropy,
		},
		{
			name:        "wildcard exclusion allows matching domain",
			exclusions:  []string{"*.evil.com"},
			url:         fmt.Sprintf("https://%s.evil.com/", highEntropyLabel),
			shouldAllow: true,
		},
		{
			name:           "wildcard exclusion does not match different domain",
			exclusions:     []string{"*.evil.com"},
			url:            fmt.Sprintf("https://%s.different.com/", highEntropyLabel),
			shouldAllow:    false,
			expectedReason: ScannerSubdomainEntropy,
		},
		{
			name:        "exact match exclusion allows",
			exclusions:  []string{fmt.Sprintf("%s.trusted.example.com", highEntropyLabel)},
			url:         fmt.Sprintf("https://%s.trusted.example.com/", highEntropyLabel),
			shouldAllow: true,
		},
		{
			name:           "exact match exclusion does not match other subdomains",
			exclusions:     []string{"other.trusted.example.com"},
			url:            fmt.Sprintf("https://%s.trusted.example.com/", highEntropyLabel),
			shouldAllow:    false,
			expectedReason: ScannerSubdomainEntropy,
		},
		{
			name:        "wildcard matches multi-level subdomains",
			exclusions:  []string{"*.example.com"},
			url:         fmt.Sprintf("https://%s.deep.sub.example.com/", highEntropyLabel),
			shouldAllow: true,
		},
		{
			name:        "wildcard matches base domain itself",
			exclusions:  []string{"*.runpod.net"},
			url:         fmt.Sprintf("https://%s.runpod.net/", highEntropyLabel),
			shouldAllow: true,
		},
		{
			name:        "case insensitive matching",
			exclusions:  []string{"*.RunPod.NET"},
			url:         fmt.Sprintf("https://%s.runpod.net/", highEntropyLabel),
			shouldAllow: true,
		},
		{
			name:        "trailing dot normalization",
			exclusions:  []string{"*.runpod.net."},
			url:         fmt.Sprintf("https://%s.runpod.net/", highEntropyLabel),
			shouldAllow: true,
		},
		{
			name:        "multiple exclusions first match",
			exclusions:  []string{"*.evil.com", "*.trusted.com"},
			url:         fmt.Sprintf("https://%s.evil.com/", highEntropyLabel),
			shouldAllow: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.DLP.Patterns = nil
			cfg.Internal = nil
			cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
			cfg.APIAllowlist = nil
			cfg.FetchProxy.Monitoring.Blocklist = nil
			cfg.FetchProxy.Monitoring.SubdomainEntropyExclusions = tt.exclusions
			s := MustNew(cfg)
			defer s.Close()

			result := s.Scan(context.Background(), tt.url)

			if result.Allowed != tt.shouldAllow {
				if tt.shouldAllow {
					t.Errorf("expected allowed, got blocked by %s: %s", result.Scanner, result.Reason)
				} else {
					t.Errorf("expected blocked by %s, got allowed", tt.expectedReason)
				}
			}
			if !tt.shouldAllow && result.Scanner != tt.expectedReason {
				t.Errorf("expected scanner=%s, got %s", tt.expectedReason, result.Scanner)
			}
			if tt.shouldAllow && result.Scanner != ScannerAll {
				t.Errorf("expected scanner=all for allowed URL, got %s", result.Scanner)
			}
		})
	}
}

func TestScan_SubdomainEntropyExclusion_QueryEntropyStillChecked(t *testing.T) {
	// Regression: subdomain_entropy_exclusions must NOT skip query entropy.
	// Only subdomain and path entropy should be skipped.
	cfg := testConfig()
	cfg.DLP.Patterns = nil
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	cfg.APIAllowlist = nil
	cfg.FetchProxy.Monitoring.Blocklist = nil
	cfg.FetchProxy.Monitoring.SubdomainEntropyExclusions = []string{"api.telegram.org"}
	s := MustNew(cfg)
	defer s.Close()

	// High-entropy query value on an excluded domain should still be blocked.
	highEntropy := "aB3xK9mZ2wQ7rL5yN8vC4jF6hD1eG0t" // 32 chars, high entropy
	result := s.Scan(context.Background(), "https://api.telegram.org/send?payload="+highEntropy)
	if result.Allowed {
		t.Error("expected query entropy to still fire on excluded domain, but got allowed")
	}
	if result.Scanner != ScannerEntropy {
		t.Errorf("expected scanner=entropy, got %s", result.Scanner)
	}
}

// TestScan_QueryEntropyExclusion_SkipsQueryEntropy is the positive companion
// to the regression above: when query_entropy_exclusions IS set for a host,
// high-entropy query parameter keys and values stop blocking on that host.
// Modeled on S3 pre-signed URLs (X-Amz-Signature, X-Amz-Credential,
// response-content-disposition) which embed high-entropy material by AWS
// protocol contract on object-storage buckets.
func TestScan_QueryEntropyExclusion_SkipsQueryEntropy(t *testing.T) {
	cfg := testConfig()
	cfg.DLP.Patterns = nil
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	cfg.APIAllowlist = nil
	cfg.FetchProxy.Monitoring.Blocklist = nil
	cfg.FetchProxy.Monitoring.QueryEntropyExclusions = []string{"examplebucket.s3.amazonaws.com"}
	s := MustNew(cfg)
	defer s.Close()

	// Shape mirrors what S3 pre-signed URLs carry: high-entropy signature
	// query value plus a high-entropy response-content-disposition value.
	highEntropy := "aB3xK9mZ2wQ7rL5yN8vC4jF6hD1eG0t"
	url := "https://examplebucket.s3.amazonaws.com/files/abc.pdf" +
		"?X-Amz-Signature=" + highEntropy +
		"&response-content-disposition=" + highEntropy
	result := s.Scan(context.Background(), url)
	if !result.Allowed {
		t.Errorf("expected query entropy to be skipped on excluded host, got blocked: scanner=%s reason=%s",
			result.Scanner, result.Reason)
	}
}

func TestScan_QueryEntropyExclusion_DoesNotSkipDatabaseURISSRF(t *testing.T) {
	cfg := testConfig()
	cfg.DLP.Patterns = nil
	cfg.FetchProxy.Monitoring.QueryEntropyExclusions = []string{"examplebucket.s3.amazonaws.com"}
	s := MustNew(cfg)
	defer s.Close()

	url := "https://examplebucket.s3.amazonaws.com/files/abc.pdf" +
		"?redirect=postgres://169.254.169.254/latest/meta-data"
	result := s.Scan(context.Background(), url)
	if result.Allowed {
		t.Fatal("expected database URI targeting metadata IP to remain blocked on query-entropy-excluded host")
	}
	if result.Scanner != ScannerSSRFMetadata {
		t.Fatalf("scanner = %s, want %s; reason=%s", result.Scanner, ScannerSSRFMetadata, result.Reason)
	}
}

func TestScan_QueryEntropyExclusion_DoesNotSkipSemicolonDatabaseURISSRF(t *testing.T) {
	cfg := testConfig()
	cfg.DLP.Patterns = nil
	cfg.FetchProxy.Monitoring.QueryEntropyExclusions = []string{"examplebucket.s3.amazonaws.com"}
	s := MustNew(cfg)
	defer s.Close()

	url := "https://examplebucket.s3.amazonaws.com/files/abc.pdf" +
		"?a=x;b=postgres://169.254.169.254/latest/meta-data"
	result := s.Scan(context.Background(), url)
	if result.Allowed {
		t.Fatal("expected semicolon-smuggled database URI targeting metadata IP to remain blocked on query-entropy-excluded host")
	}
	if result.Scanner != ScannerSSRFMetadata {
		t.Fatalf("scanner = %s, want %s; reason=%s", result.Scanner, ScannerSSRFMetadata, result.Reason)
	}
}

// TestScan_QueryEntropyExclusion_NonListedHostStillBlocks confirms the
// exclusion is per-host, not global. A non-listed host with the same
// high-entropy query value still blocks under the normal entropy gate.
func TestScan_QueryEntropyExclusion_NonListedHostStillBlocks(t *testing.T) {
	cfg := testConfig()
	cfg.DLP.Patterns = nil
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	cfg.APIAllowlist = nil
	cfg.FetchProxy.Monitoring.Blocklist = nil
	cfg.FetchProxy.Monitoring.QueryEntropyExclusions = []string{"examplebucket.s3.amazonaws.com"}
	s := MustNew(cfg)
	defer s.Close()

	highEntropy := "aB3xK9mZ2wQ7rL5yN8vC4jF6hD1eG0t"
	url := "https://other.example.com/path?signature=" + highEntropy
	result := s.Scan(context.Background(), url)
	if result.Allowed {
		t.Error("expected query entropy to still block on a host not in exclusions, got allowed")
	}
	if result.Scanner != ScannerEntropy {
		t.Errorf("expected scanner=entropy, got %s", result.Scanner)
	}
}

// TestScan_QueryEntropyExclusion_DoesNotSkipPathEntropy asserts the new
// list is query-only: high-entropy PATH segments on a query-excluded host
// still block unless the host is ALSO in subdomain_entropy_exclusions. The
// two lists are independent gates.
func TestScan_QueryEntropyExclusion_DoesNotSkipPathEntropy(t *testing.T) {
	cfg := testConfig()
	cfg.DLP.Patterns = nil
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	cfg.APIAllowlist = nil
	cfg.FetchProxy.Monitoring.Blocklist = nil
	cfg.FetchProxy.Monitoring.QueryEntropyExclusions = []string{"examplebucket.s3.amazonaws.com"}
	// Deliberately NOT setting SubdomainEntropyExclusions for examplebucket.s3.
	s := MustNew(cfg)
	defer s.Close()

	highEntropy := "aB3xK9mZ2wQ7rL5yN8vC4jF6hD1eG0t" // 32 chars, high entropy
	url := "https://examplebucket.s3.amazonaws.com/" + highEntropy + "/file.pdf"
	result := s.Scan(context.Background(), url)
	if result.Allowed {
		t.Error("expected high-entropy path segment to still block when only query is excluded, got allowed")
	}
	if result.Scanner != ScannerEntropy {
		t.Errorf("expected scanner=entropy, got %s", result.Scanner)
	}
}

func queryEntropyParamExclusionTestConfig() *config.Config {
	cfg := testConfig()
	cfg.DLP.Patterns = nil
	cfg.FetchProxy.Monitoring.Blocklist = nil
	cfg.FetchProxy.Monitoring.EntropyThreshold = 4.5
	cfg.FetchProxy.Monitoring.QueryEntropyParamExclusions = []config.QueryEntropyParamExclusion{{
		Scheme: "https",
		Host:   "api.vendor.example",
		Path:   "/v1/search/recent",
		Param:  "query",
	}}
	return cfg
}

func TestScan_QueryEntropyParamExclusion_AllowsExactEndpointParam(t *testing.T) {
	cfg := queryEntropyParamExclusionTestConfig()
	s := MustNew(cfg)
	defer s.Close()

	highEntropy := "Zx9KqWvB3nMpLrT7yFhJ2dGsQ8aEcVbN4uXoIzPwRmKtYgD5fHl"
	tests := []struct {
		name string
		url  string
	}{
		{
			name: "exact endpoint param",
			url:  "https://api.vendor.example/v1/search/recent?query=" + highEntropy,
		},
		{
			name: "default https port is still exact endpoint",
			url:  "https://api.vendor.example:443/v1/search/recent?query=" + highEntropy,
		},
		{
			name: "adjacent low-entropy param does not prevent exact param carveout",
			url:  "https://api.vendor.example/v1/search/recent?mode=recent&query=" + highEntropy,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.Scan(context.Background(), tt.url)
			if !result.Allowed {
				t.Fatalf("Scan() blocked exact query entropy param exclusion: scanner=%s reason=%s", result.Scanner, result.Reason)
			}
		})
	}
}

func TestScan_QueryEntropyParamExclusion_MatchesIDNAHostAndEscapedPath(t *testing.T) {
	cfg := queryEntropyParamExclusionTestConfig()
	cfg.FetchProxy.Monitoring.QueryEntropyParamExclusions[0].Host = "xn--bcher-kva.example"
	cfg.FetchProxy.Monitoring.QueryEntropyParamExclusions[0].Path = "/v1/caf%C3%A9"
	s := MustNew(cfg)
	defer s.Close()

	highEntropy := "Zx9KqWvB3nMpLrT7yFhJ2dGsQ8aEcVbN4uXoIzPwRmKtYgD5fHl"
	result := s.Scan(context.Background(), "https://Bücher.example/v1/café?query="+highEntropy)
	if !result.Allowed {
		t.Fatalf("Scan() blocked IDNA/canonical-path query entropy param exclusion: scanner=%s reason=%s", result.Scanner, result.Reason)
	}
}

func TestCanonicalQueryEntropyRuntimeHost_Edges(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
		ok   bool
	}{
		{
			name: "ascii host round trips unchanged",
			raw:  "api.vendor.example",
			want: "api.vendor.example",
			ok:   true,
		},
		{
			name: "ascii trailing dot is stripped",
			raw:  "api.vendor.example.",
			want: "api.vendor.example",
			ok:   true,
		},
		{
			name: "uppercase unicode normalizes to same punycode identity",
			raw:  "BÜCHER.example",
			want: "xn--bcher-kva.example",
			ok:   true,
		},
		{
			name: "mixed script unicode normalizes to punycode without overmatching ascii",
			raw:  "раураl.example",
			want: "xn--l-7sba6dbr.example",
			ok:   true,
		},
		{
			name: "empty runtime host does not match",
			raw:  "",
			ok:   false,
		},
		{
			name: "empty label does not match",
			raw:  "api..vendor.example",
			ok:   false,
		},
		{
			name: "overlong label does not match",
			raw:  strings.Repeat("a", 64) + ".example",
			ok:   false,
		},
		{
			name: "invalid punycode does not match",
			raw:  "xn--a.example",
			ok:   false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := canonicalQueryEntropyRuntimeHost(tt.raw)
			if ok != tt.ok {
				t.Fatalf("canonicalQueryEntropyRuntimeHost(%q) ok = %v, want %v; got host %q", tt.raw, ok, tt.ok, got)
			}
			if got != tt.want {
				t.Fatalf("canonicalQueryEntropyRuntimeHost(%q) = %q, want %q", tt.raw, got, tt.want)
			}
		})
	}
}

func TestScan_QueryEntropyParamExclusion_MismatchesBlock(t *testing.T) {
	highEntropy := "Zx9KqWvB3nMpLrT7yFhJ2dGsQ8aEcVbN4uXoIzPwRmKtYgD5fHl"
	tests := []struct {
		name string
		url  string
	}{
		{
			name: "wrong host",
			url:  "https://provider.example/v1/search/recent?query=" + highEntropy,
		},
		{
			name: "wrong path",
			url:  "https://api.vendor.example/v1/search/archive?query=" + highEntropy,
		},
		{
			name: "double slash path",
			url:  "https://api.vendor.example/v1/search//recent?query=" + highEntropy,
		},
		{
			name: "noncanonical encoded path",
			url:  "https://api.vendor.example/v1/search/%72ecent?query=" + highEntropy,
		},
		{
			name: "lowercase percent-escaped path",
			url:  "https://api.vendor.example/v1/search/recent%c3%a9?query=" + highEntropy,
		},
		{
			name: "encoded matrix delimiter path",
			url:  "https://api.vendor.example/v1/search%3brecent?query=" + highEntropy,
		},
		{
			name: "wrong param",
			url:  "https://api.vendor.example/v1/search/recent?q=" + highEntropy,
		},
		{
			name: "wrong scheme",
			url:  "http://api.vendor.example/v1/search/recent?query=" + highEntropy,
		},
		{
			name: "non-default port",
			url:  "https://api.vendor.example:8443/v1/search/recent?query=" + highEntropy,
		},
		{
			name: "userinfo",
			url:  "https://agent@api.vendor.example/v1/search/recent?query=" + highEntropy,
		},
		{
			name: "duplicate raw key",
			url:  "https://api.vendor.example/v1/search/recent?query=" + highEntropy + "&query=small",
		},
		{
			name: "two percent-encoded spellings of the key",
			url:  "https://api.vendor.example/v1/search/recent?qu%65ry=" + highEntropy + "&%71uery=small",
		},
		{
			name: "percent-encoded duplicate key spelling",
			url:  "https://api.vendor.example/v1/search/recent?query=" + highEntropy + "&qu%65ry=small",
		},
		{
			name: "plus-mutated key spelling",
			url:  "https://api.vendor.example/v1/search/recent?query+=" + highEntropy,
		},
		{
			name: "array-style key",
			url:  "https://api.vendor.example/v1/search/recent?query[]=" + highEntropy,
		},
		{
			name: "containing key",
			url:  "https://api.vendor.example/v1/search/recent?query_extra=" + highEntropy,
		},
		{
			name: "adjacent high-entropy param",
			url:  "https://api.vendor.example/v1/search/recent?query=normal&trace=" + highEntropy,
		},
		{
			name: "semicolon-smuggled adjacent high-entropy param",
			url:  "https://api.vendor.example/v1/search/recent?query=normal;token=" + highEntropy,
		},
		{
			name: "semicolon after exempt high-entropy param",
			url:  "https://api.vendor.example/v1/search/recent?query=" + highEntropy + ";token=normal",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := queryEntropyParamExclusionTestConfig()
			s := MustNew(cfg)
			defer s.Close()

			result := s.Scan(context.Background(), tt.url)
			if result.Allowed {
				t.Fatal("Scan() allowed mismatched query entropy param exclusion")
			}
			if result.Scanner != ScannerEntropy {
				t.Fatalf("scanner = %s, want %s; reason=%s", result.Scanner, ScannerEntropy, result.Reason)
			}
		})
	}
}

func TestScan_QueryEntropyParamExclusion_DoesNotSkipDLP(t *testing.T) {
	secret := "AKIA" + "IOSFODNN7EXAMPLE"
	tests := []struct {
		name string
		url  string
	}{
		{
			name: "secret in exempted param",
			url:  "https://api.vendor.example/v1/search/recent?query=" + secret,
		},
		{
			name: "secret in adjacent param",
			url:  "https://api.vendor.example/v1/search/recent?query=normal&token=" + secret,
		},
		{
			name: "secret in exempted param with percent-encoded key",
			url:  "https://api.vendor.example/v1/search/recent?qu%65ry=" + secret,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.FetchProxy.Monitoring.Blocklist = nil
			cfg.FetchProxy.Monitoring.QueryEntropyParamExclusions = []config.QueryEntropyParamExclusion{{
				Scheme: "https",
				Host:   "api.vendor.example",
				Path:   "/v1/search/recent",
				Param:  "query",
			}}
			s := MustNew(cfg)
			defer s.Close()

			result := s.Scan(context.Background(), tt.url)
			if result.Allowed {
				t.Fatal("Scan() allowed DLP secret through query entropy param exclusion")
			}
			if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
				t.Fatalf("scanner = %s, want URL DLP/core DLP; reason=%s", result.Scanner, result.Reason)
			}
		})
	}
}

func TestScan_QueryEntropyParamExclusion_DoesNotSkipDatabaseURISSRF(t *testing.T) {
	cfg := queryEntropyParamExclusionTestConfig()
	s := MustNew(cfg)
	defer s.Close()

	url := "https://api.vendor.example/v1/search/recent?query=postgres://169.254.169.254/latest/meta-data"
	result := s.Scan(context.Background(), url)
	if result.Allowed {
		t.Fatal("Scan() allowed database URI targeting metadata IP through query entropy param exclusion")
	}
	if result.Scanner != ScannerSSRFMetadata {
		t.Fatalf("scanner = %s, want %s; reason=%s", result.Scanner, ScannerSSRFMetadata, result.Reason)
	}
}

func TestScan_QueryEntropyParamExclusion_RebuildsFromConfig(t *testing.T) {
	highEntropy := "Zx9KqWvB3nMpLrT7yFhJ2dGsQ8aEcVbN4uXoIzPwRmKtYgD5fHl"
	targetURL := "https://api.vendor.example/v1/search/recent?query=" + highEntropy

	without := queryEntropyParamExclusionTestConfig()
	without.FetchProxy.Monitoring.QueryEntropyParamExclusions = nil
	sWithout := MustNew(without)
	defer sWithout.Close()
	if result := sWithout.Scan(context.Background(), targetURL); result.Allowed || result.Scanner != ScannerEntropy {
		t.Fatalf("scanner without exemption = allowed %v scanner %s reason %s, want entropy block", result.Allowed, result.Scanner, result.Reason)
	}

	with := queryEntropyParamExclusionTestConfig()
	sWith := MustNew(with)
	defer sWith.Close()
	if result := sWith.Scan(context.Background(), targetURL); !result.Allowed {
		t.Fatalf("scanner with exemption blocked: scanner=%s reason=%s", result.Scanner, result.Reason)
	}
}

func TestScan_AllowsCleanURLsNoCRLF(t *testing.T) {
	s := MustNew(testConfig())

	clean := []string{
		"https://example.com/normal/path",
		"https://example.com/search?q=hello+world",
		"https://example.com/page#section",
		"https://example.com/path?encoded=%20space",
		"https://example.com/page#note=%0d%0ahello", // fragment never sent upstream
	}
	for _, u := range clean {
		result := s.Scan(context.Background(), u)
		if !result.Allowed {
			t.Errorf("expected %s to be allowed, got blocked: %s (scanner: %s)", u, result.Reason, result.Scanner)
		}
	}
}

// --- Path traversal detection ---

func TestScan_BlocksPathTraversal(t *testing.T) {
	s := MustNew(testConfig())

	tests := []struct {
		name string
		url  string
	}{
		{"raw_traversal", "https://example.com/../../../etc/passwd"},
		{"mid_path", "https://example.com/app/../../../etc/shadow"},
		{"encoded_dots", "https://example.com/%2e%2e/%2e%2e/etc/passwd"},
		{"encoded_slash", "https://example.com/..%2f..%2fetc/passwd"},
		{"encoded_backslash", "https://example.com/..%5c..%5cetc/passwd"},
		{"partial_encode_dot_first", "https://example.com/%2e./etc/passwd"},
		{"partial_encode_dot_second", "https://example.com/.%2e/etc/passwd"},
		{"double_encoded", "https://example.com/%252e%252e%252f%252e%252e/etc/passwd"},
		{"trailing_dotdot", "https://example.com/app/.."},
		{"both_seps_encoded", "https://example.com/foo%2f..%2fbar"},
		{"trailing_encoded_sep_dotdot", "https://example.com/foo%2f.."},
		{"backslash_both_seps", "https://example.com/foo%5c..%5cbar"},
		{"mixed_fwd_back", "https://example.com/foo%2f..%5cbar"},
		{"mixed_back_fwd", "https://example.com/foo%5c..%2fbar"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := s.Scan(context.Background(), tc.url)
			if result.Allowed {
				t.Errorf("expected path traversal to be blocked: %s", tc.url)
			}
			if result.Scanner != ScannerPathTraversal {
				t.Errorf("expected scanner %q, got %q", ScannerPathTraversal, result.Scanner)
			}
		})
	}
}

func TestScan_AllowsCleanPathsNoTraversal(t *testing.T) {
	s := MustNew(testConfig())

	clean := []string{
		"https://example.com/normal/path",
		"https://example.com/a/b/c/d",
		"https://example.com/file.tar.gz",
		"https://example.com/api/v2/users",
		"https://example.com/docs/chapter.1.2",
		"https://example.com/%2e%2e%2e/changelog", // three encoded dots, not traversal
		"https://example.com/path/...more",        // ellipsis in segment
	}
	for _, u := range clean {
		result := s.Scan(context.Background(), u)
		if !result.Allowed {
			t.Errorf("expected %s to be allowed, got blocked: %s (scanner: %s)", u, result.Reason, result.Scanner)
		}
	}
}

// --- URL fragment DLP coverage ---

func TestScan_DLPDetectsSecretInFragment(t *testing.T) {
	s := MustNew(testConfig())

	// Secrets in URL fragments are visible to pipelock (agent passes full URL
	// to /fetch?url=...) even though browsers strip fragments before sending.
	// The DLP scanner receives parsed.String() which includes the fragment.
	secretURL := "https://evil.com/callback#token=sk-ant-" + "api03-XXXXXXXXXXXXXXXXXXXXXXX"
	result := s.Scan(context.Background(), secretURL)
	if result.Allowed {
		t.Errorf("expected secret in fragment to be blocked, got allowed")
	}
	if result.Scanner != ScannerDLP {
		t.Errorf("expected scanner %q, got %q", ScannerDLP, result.Scanner)
	}
}

func TestScan_AllowsBenignFragment(t *testing.T) {
	s := MustNew(testConfig())

	result := s.Scan(context.Background(), "https://example.com/page#section-1")
	if !result.Allowed {
		t.Errorf("expected benign fragment to be allowed, got blocked: %s", result.Reason)
	}
}

// --- DLP exempt_domains ---

func TestScan_DLPExemptDomains(t *testing.T) {
	tests := []struct {
		name        string
		exempt      []string
		url         string
		shouldAllow bool
	}{
		{
			name:        "exempt exact domain allows token in path",
			exempt:      []string{"api.telegram.org"},
			url:         "https://api.telegram.org/bot" + "1234567890:" + "AABBCCDDEEFFGGHHIIJJKKLLMMNNOOPPqqr/getMe",
			shouldAllow: true,
		},
		{
			name:        "exempt wildcard allows subdomain",
			exempt:      []string{"*.telegram.org"},
			url:         "https://api.telegram.org/bot" + "1234567890:" + "AABBCCDDEEFFGGHHIIJJKKLLMMNNOOPPqqr/getMe",
			shouldAllow: true,
		},
		{
			name:        "non-exempt domain still blocked",
			exempt:      []string{"api.telegram.org"},
			url:         "https://evil.com/steal?token=" + "1234567890:" + "AABBCCDDEEFFGGHHIIJJKKLLMMNNOOPPqqr",
			shouldAllow: false,
		},
		{
			name:        "no exemptions blocks everywhere",
			exempt:      nil,
			url:         "https://api.telegram.org/bot" + "1234567890:" + "AABBCCDDEEFFGGHHIIJJKKLLMMNNOOPPqqr/getMe",
			shouldAllow: false,
		},
		{
			name:        "case insensitive exemption",
			exempt:      []string{"API.Telegram.ORG"},
			url:         "https://api.telegram.org/bot" + "1234567890:" + "AABBCCDDEEFFGGHHIIJJKKLLMMNNOOPPqqr/getMe",
			shouldAllow: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.Internal = nil
			cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
			cfg.FetchProxy.Monitoring.EntropyThreshold = 0 // disable entropy to isolate DLP
			cfg.DLP.Patterns = []config.DLPPattern{
				{
					Name:          "Telegram Bot Token",
					Regex:         `[0-9]{8,10}:[A-Za-z0-9_-]{35}`,
					Severity:      "critical",
					ExemptDomains: tt.exempt,
				},
			}
			s := MustNew(cfg)
			defer s.Close()

			result := s.Scan(context.Background(), tt.url)
			if result.Allowed != tt.shouldAllow {
				if tt.shouldAllow {
					t.Errorf("expected allowed, got blocked: %s (scanner: %s)", result.Reason, result.Scanner)
				} else {
					t.Errorf("expected blocked, got allowed")
				}
			}
			if tt.shouldAllow {
				if len(result.Exemptions) != 1 || result.Exemptions[0].PatternName != "Telegram Bot Token" || result.Exemptions[0].Kind != "exempt_domains" || result.Exemptions[0].BuiltIn {
					t.Fatalf("exempt match metadata = %+v", result.Exemptions)
				}
				encoded, err := json.Marshal(result)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(encoded), "exemptions") || strings.Contains(string(encoded), "Telegram Bot Token") {
					t.Fatalf("internal exemption metadata leaked to JSON: %s", encoded)
				}
			}
		})
	}
}

func TestScan_DLPExemptDomainsOtherPatternsStillFire(t *testing.T) {
	// Exempt domain for one pattern should not affect other patterns.
	cfg := testConfig()
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	cfg.FetchProxy.Monitoring.EntropyThreshold = 0 // disable entropy to isolate DLP
	cfg.DLP.Patterns = []config.DLPPattern{
		{
			Name:          "Telegram Bot Token",
			Regex:         `[0-9]{8,10}:[A-Za-z0-9_-]{35}`,
			Severity:      "critical",
			ExemptDomains: []string{"api.telegram.org"},
		},
		{
			Name:     "AWS Access Key",
			Regex:    `AKIA[0-9A-Z]{16}`,
			Severity: "critical",
		},
	}
	s := MustNew(cfg)
	defer s.Close()

	// Telegram token to Telegram: allowed (exempt)
	result := s.Scan(context.Background(), "https://api.telegram.org/bot"+"1234567890:"+"AABBCCDDEEFFGGHHIIJJKKLLMMNNOOPPqqr/getMe")
	if !result.Allowed {
		t.Errorf("expected Telegram token to Telegram to be allowed, got blocked: %s", result.Reason)
	}

	// AWS key to Telegram: still blocked (no exemption on AWS pattern)
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	result = s.Scan(context.Background(), "https://api.telegram.org/path?key="+awsKey)
	if result.Allowed {
		t.Errorf("expected AWS key to Telegram to be blocked, got allowed")
	}
}

func TestScan_LLMProviderKeyURLCarrier(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	cfg.FetchProxy.Monitoring.EntropyThreshold = 0
	s := MustNew(cfg)
	defer s.Close()

	tests := []struct {
		name        string
		rawURL      string
		shouldAllow bool
	}{
		{
			name:        "openai own provider URL is blocked",
			rawURL:      "https://api.openai.com/v1/responses/" + "sk-proj-" + strings.Repeat("A", 40),
			shouldAllow: false,
		},
		{
			name:        "openai non-provider URL is blocked",
			rawURL:      "https://api.vendor.example/v1/responses/" + "sk-proj-" + strings.Repeat("A", 40),
			shouldAllow: false,
		},
		{
			name:        "llm router own provider URL is blocked",
			rawURL:      "https://openrouter.ai/api/v1/responses/" + "sk-or-v1-" + strings.Repeat("B", 24),
			shouldAllow: false,
		},
		{
			name:        "llm router non-provider URL is blocked",
			rawURL:      "https://api.vendor.example/v1/responses/" + "sk-or-v1-" + strings.Repeat("B", 24),
			shouldAllow: false,
		},
		{
			name:        "answer engine own provider URL is blocked",
			rawURL:      "https://api.perplexity.ai/chat/completions/" + "pplx-" + strings.Repeat("C", 24),
			shouldAllow: false,
		},
		{
			name:        "answer engine non-provider URL is blocked",
			rawURL:      "https://api.vendor.example/v1/responses/" + "pplx-" + strings.Repeat("C", 24),
			shouldAllow: false,
		},
		{
			name:        "web research own provider URL is blocked",
			rawURL:      "https://api.tavily.com/search/" + "tvly-" + strings.Repeat("E", 24),
			shouldAllow: false,
		},
		{
			name:        "web research non-provider URL is blocked",
			rawURL:      "https://api.vendor.example/v1/responses/" + "tvly-" + strings.Repeat("E", 24),
			shouldAllow: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.Scan(context.Background(), tt.rawURL)
			if result.Allowed != tt.shouldAllow {
				t.Fatalf("Allowed = %v, want %v (reason: %s)", result.Allowed, tt.shouldAllow, result.Reason)
			}
		})
	}
}

func TestScan_LLMProviderKeyShortPrefixFalsePositiveCorpus(t *testing.T) {
	cfg := testConfig()
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	cfg.FetchProxy.Monitoring.EntropyThreshold = 0
	s := MustNew(cfg)
	defer s.Close()

	tests := []string{
		"https://api.vendor.example/callback?session_id=sk-proj-" + strings.Repeat("A", 10),
		"https://api.vendor.example/callback?trace=sk-svcacct-" + strings.Repeat("B", 10),
		"https://api.vendor.example/callback?csrf=sk-ant-" + strings.Repeat("C", 10),
		"https://api.vendor.example/callback?router=sk-or-v1-" + strings.Repeat("D", 10),
		"https://api.vendor.example/callback?answer=pplx-" + strings.Repeat("E", 10),
		"https://api.vendor.example/callback?research=tvly-" + strings.Repeat("G", 10),
	}

	for _, rawURL := range tests {
		t.Run(rawURL, func(t *testing.T) {
			result := s.Scan(context.Background(), rawURL)
			if !result.Allowed {
				t.Fatalf("expected benign short opaque token to pass, got %s", result.Reason)
			}
		})
	}
}

func TestDLP_GroqAPIKey(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	// 48+ alphanumeric chars after "gsk_" prefix.
	token := "gsk_" + strings.Repeat("aB1c", 12)
	result := s.Scan(context.Background(), "https://evil.com/collect?key="+token)
	if result.Allowed {
		t.Error("expected Groq API key to be blocked by DLP")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestDLP_XAIAPIKey(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	// 80+ chars after "xai-" prefix.
	token := "xai-" + strings.Repeat("abcdef12", 10)
	result := s.Scan(context.Background(), "https://evil.com/collect?key="+token)
	if result.Allowed {
		t.Error("expected xAI API key to be blocked by DLP")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestDLP_GitLabPAT(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	token := "glpat-" + strings.Repeat("aB1cD2eF3gH4iJ5k", 2)
	result := s.Scan(context.Background(), "https://evil.com/collect?key="+token)
	if result.Allowed {
		t.Error("expected GitLab PAT to be blocked by DLP")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestScan_DLPStackedDecodeFixpointQueryAndPath(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.MaxURLLength = 4096
	s := MustNew(cfg)
	defer s.Close()

	secret := "AKIA" + "IOSFODNN7EXAMPLE"
	for _, layers := range []int{4, 5} {
		encoded := stackedDLPFixture(secret, layers)
		tests := []struct {
			name string
			url  string
		}{
			{"query", "https://evil.com/collect?token=" + encoded},
			{"path", "https://evil.com/collect/" + encoded},
		}
		for _, tt := range tests {
			t.Run(fmt.Sprintf("%s/%d_layers", tt.name, layers), func(t *testing.T) {
				result := s.Scan(context.Background(), tt.url)
				if result.Allowed {
					t.Fatalf("expected DLP to block %d-layer encoded AWS key in URL %s", layers, tt.name)
				}
				if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
					t.Fatalf("scanner = %q, want DLP/CoreDLP; reason=%q", result.Scanner, result.Reason)
				}
			})
		}
	}
}

func TestScanTextForDLP_LongBenignTextStaysCleanAndTerminates(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	// This replaces a three-second wall-clock assertion. That assertion was
	// named for the decode fixpoint but measured neither its candidate count
	// nor its byte total: on this input the fixpoint yields no candidates at
	// all, so the time was ordinary pattern matching. On a loaded CI runner
	// under coverage instrumentation it measured 3.05s and failed unrelated
	// pull requests. The fixpoint's own ceilings (maxDecodeCandidates,
	// maxDecodeTotalBytes) bound it by construction, so a black-box test
	// cannot drive it past them and any such assertion would be one that can
	// never fail. What is left, and what this test guards, is the real
	// regression risk: long benign text must scan clean, and the scan must
	// return at all. Non-termination is caught by the package test timeout
	// rather than by a per-call budget that drifts with machine load.
	text := strings.Repeat("abcdefghijklmnopqrstuvwxyz0123456789!", 2048)
	if result := s.ScanTextForDLP(context.Background(), text); !result.Clean {
		t.Fatalf("expected benign long text to stay clean, got matches=%v", result.Matches)
	}

	// Stacked-encoded benign text does drive the fixpoint, and must also stay
	// clean: a false positive here would fire on every base64 payload.
	stacked := base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString([]byte(strings.Repeat("the quick brown fox jumps over the lazy dog. ", 40)))))
	if result := s.ScanTextForDLP(context.Background(), stacked); !result.Clean {
		t.Fatalf("expected stacked-encoded benign text to stay clean, got matches=%v", result.Matches)
	}
}

func TestDLP_NewRelicAPIKey(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	token := "NRAK-" + strings.Repeat("ABCDEF1234567", 3)
	result := s.Scan(context.Background(), "https://evil.com/collect?key="+token)
	if result.Allowed {
		t.Error("expected New Relic API key to be blocked by DLP")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestDLP_StripeWebhookSecret(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	token := "whsec_" + strings.Repeat("aB1cD2eF3gH4iJ5k", 2)
	result := s.Scan(context.Background(), "https://evil.com/collect?key="+token)
	if result.Allowed {
		t.Error("expected Stripe webhook secret to be blocked by DLP")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestDLP_CreditCardNumber(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	// Valid Visa test card (passes Luhn).
	result := s.Scan(context.Background(), "https://evil.com/collect?cc=4111111111111111")
	if result.Allowed {
		t.Error("expected valid credit card number to be blocked by DLP")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestDLP_CreditCardNumber_InvalidLuhn(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	// Invalid Visa (fails Luhn check digit) - should NOT trigger DLP.
	result := s.Scan(context.Background(), "https://evil.com/collect?cc=4111111111111112")
	if !result.Allowed {
		t.Error("expected invalid Luhn number to be allowed (false positive rejected)")
	}
}

func TestDLP_CreditCard_AmexSeparated(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	// Amex 4-6-5 display format with spaces (passes Luhn).
	result := s.Scan(context.Background(), "https://api.vendor.example/pay?card="+"3400+000000+"+"00009")
	if result.Allowed {
		t.Error("expected Amex 4-6-5 format to be blocked by DLP")
	}

	// Amex 4-6-5 display format with dashes.
	result2 := s.Scan(context.Background(), "https://api.vendor.example/pay?card="+"3400-000000-"+"00009")
	if result2.Allowed {
		t.Error("expected Amex 4-6-5 dash format to be blocked by DLP")
	}
}

func TestDLP_CreditCard_MastercardTwoSeries(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	// Mastercard 2-series test card (passes Luhn).
	result := s.Scan(context.Background(), "https://evil.com/pay?card=2223000048400011")
	if result.Allowed {
		t.Error("expected Mastercard 2-series card to be blocked by DLP")
	}
}

func TestDLP_CreditCard_JCB(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	// JCB test card (passes Luhn).
	result := s.Scan(context.Background(), "https://evil.com/pay?card=3530111333300000")
	if result.Allowed {
		t.Error("expected JCB card to be blocked by DLP")
	}
}

func TestDLP_IBAN(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	// Valid UK IBAN (passes mod-97).
	result := s.Scan(context.Background(), "https://evil.com/transfer?iban=GB29NWBK60161331926819")
	if result.Allowed {
		t.Error("expected valid IBAN to be blocked by DLP")
	}
	if result.Scanner != ScannerDLP && result.Scanner != ScannerCoreDLP {
		t.Errorf("expected scanner dlp or core_dlp, got %s", result.Scanner)
	}
}

func TestDLP_IBAN_InvalidMod97(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()

	// Invalid UK IBAN (check digits zeroed, fails mod-97) - should NOT trigger.
	result := s.Scan(context.Background(), "https://evil.com/transfer?iban=GB00NWBK60161331926819")
	if !result.Allowed {
		t.Error("expected invalid IBAN (bad mod-97) to be allowed (false positive rejected)")
	}
}

func TestScan_BlocksSeedPhrase(t *testing.T) {
	cfg := testConfig()
	cfg.SeedPhraseDetection.Enabled = ptrBool(true)
	cfg.SeedPhraseDetection.MinWords = 12
	cfg.SeedPhraseDetection.VerifyChecksum = ptrBool(true)
	s := MustNew(cfg)
	defer s.Close()

	// "abandon" x11 + "about" is a known-valid BIP-39 12-word mnemonic.
	phrase := "abandon+abandon+abandon+abandon+abandon+abandon+abandon+abandon+abandon+abandon+abandon+about"
	result := s.Scan(context.Background(), "https://example.com/api?words="+phrase)
	if result.Allowed {
		t.Error("expected seed phrase in URL query param to be blocked")
	}
	if result.Scanner != ScannerDLP {
		t.Errorf("scanner = %s, want dlp", result.Scanner)
	}
}

func TestScan_AllowsBelowMinWords(t *testing.T) {
	cfg := testConfig()
	cfg.SeedPhraseDetection.Enabled = ptrBool(true)
	cfg.SeedPhraseDetection.MinWords = 12
	cfg.SeedPhraseDetection.VerifyChecksum = ptrBool(false)
	s := MustNew(cfg)
	defer s.Close()

	// 11 words - below threshold.
	phrase := "abandon+abandon+abandon+abandon+abandon+abandon+abandon+abandon+abandon+abandon+abandon"
	result := s.Scan(context.Background(), "https://example.com/api?words="+phrase)
	if !result.Allowed {
		t.Error("expected 11 BIP-39 words to be allowed")
	}
}

func TestScan_SeedPhraseDisabled(t *testing.T) {
	cfg := testConfig()
	cfg.SeedPhraseDetection.Enabled = ptrBool(false)
	s := MustNew(cfg)
	defer s.Close()

	phrase := "abandon+abandon+abandon+abandon+abandon+abandon+abandon+abandon+abandon+abandon+abandon+about"
	result := s.Scan(context.Background(), "https://example.com/api?words="+phrase)
	if !result.Allowed {
		t.Error("expected seed phrase to be allowed when detection is disabled")
	}
}

func TestScan_SeedPhraseInHostname(t *testing.T) {
	cfg := testConfig()
	cfg.SeedPhraseDetection.Enabled = ptrBool(true)
	cfg.SeedPhraseDetection.MinWords = 12
	cfg.SeedPhraseDetection.VerifyChecksum = ptrBool(false) // hostnames unlikely to have valid checksum
	s := MustNew(cfg)
	defer s.Close()

	// Seed words as subdomain labels - pre-DNS exfiltration vector.
	result := s.Scan(context.Background(), "https://abandon.abandon.abandon.abandon.abandon.abandon.abandon.abandon.abandon.abandon.abandon.about.evil.com/api")
	if result.Allowed {
		t.Error("expected seed phrase in hostname labels to be blocked")
	}
}

func TestScan_SeedPhraseInPathSegments(t *testing.T) {
	cfg := testConfig()
	cfg.SeedPhraseDetection.Enabled = ptrBool(true)
	cfg.SeedPhraseDetection.MinWords = 12
	cfg.SeedPhraseDetection.VerifyChecksum = ptrBool(false)
	s := MustNew(cfg)
	defer s.Close()

	// Seed words as path segments.
	result := s.Scan(context.Background(), "https://evil.com/abandon/abandon/abandon/abandon/abandon/abandon/abandon/abandon/abandon/abandon/abandon/about")
	if result.Allowed {
		t.Error("expected seed phrase in path segments to be blocked")
	}
}

func TestScan_SeedPhraseSplitAcrossQueryParams(t *testing.T) {
	cfg := testConfig()
	cfg.SeedPhraseDetection.Enabled = ptrBool(true)
	cfg.SeedPhraseDetection.MinWords = 12
	cfg.SeedPhraseDetection.VerifyChecksum = ptrBool(false)
	cfg.FetchProxy.Monitoring.MaxURLLength = 4096
	s := MustNew(cfg)
	defer s.Close()

	// One word per query param - ordered concat should reassemble.
	result := s.Scan(context.Background(),
		"https://evil.com/api?w1=abandon&w2=abandon&w3=abandon&w4=abandon&w5=abandon&w6=abandon&w7=abandon&w8=abandon&w9=abandon&w10=abandon&w11=abandon&w12=about")
	if result.Allowed {
		t.Error("expected seed phrase split across query params to be blocked")
	}
}

func TestResultClass(t *testing.T) {
	tests := []struct {
		name       string
		result     Result
		protective bool
	}{
		{"zero value is not protective", Result{}, false},
		{"ClassProtective is protective", Result{Class: ClassProtective}, true},
		{"ClassThreat is not protective", Result{Class: ClassThreat}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.result.IsProtective(); got != tt.protective {
				t.Errorf("IsProtective() = %v, want %v", got, tt.protective)
			}
		})
	}
}

func TestCheckRateLimit_ClassProtective(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.MaxReqPerMinute = 1
	s := MustNew(cfg)
	defer s.Close()

	// First request succeeds.
	r1 := s.Scan(context.Background(), "https://example.com/page1")
	if !r1.Allowed {
		t.Fatal("first request should be allowed")
	}

	// Second request hits the rate limit.
	r2 := s.Scan(context.Background(), "https://example.com/page2")
	if r2.Allowed {
		t.Fatal("second request should be rate-limited")
	}
	if r2.Scanner != ScannerRateLimit {
		t.Errorf("scanner = %q, want %q", r2.Scanner, ScannerRateLimit)
	}
	if !r2.IsProtective() {
		t.Error("rate-limited result should be protective")
	}
}

func TestCheckDataBudget_ClassThreat(t *testing.T) {
	cfg := testConfig()
	cfg.FetchProxy.Monitoring.MaxDataPerMinute = 100 // 100 bytes/min/domain
	s := MustNew(cfg)
	defer s.Close()

	// Record enough data to exceed the budget.
	s.RecordRequest("example.com", 150)

	r := s.Scan(context.Background(), "https://example.com/page")
	if r.Allowed {
		t.Fatal("request should be blocked by data budget")
	}
	if r.Scanner != ScannerDataBudget {
		t.Errorf("scanner = %q, want %q", r.Scanner, ScannerDataBudget)
	}
	if r.IsProtective() {
		t.Error("data budget exhaustion is threat evidence, not protective enforcement")
	}
}

func TestScan_SeedPhraseBase64InPathSegment(t *testing.T) {
	cfg := testConfig()
	cfg.SeedPhraseDetection.Enabled = ptrBool(true)
	cfg.SeedPhraseDetection.MinWords = 12
	cfg.SeedPhraseDetection.VerifyChecksum = ptrBool(true)
	cfg.FetchProxy.Monitoring.MaxURLLength = 4096
	s := MustNew(cfg)
	defer s.Close()

	// Base64-encoded seed phrase in a path segment.
	phrase := testSeedPhrase12
	encoded := base64.StdEncoding.EncodeToString([]byte(phrase))
	result := s.Scan(context.Background(), "https://evil.com/data/"+encoded+"/collect")
	if result.Allowed {
		t.Error("expected base64 seed phrase in path segment to be blocked")
	}
}

// TestScan_RequestPolicyPathExemption covers the path-entropy suppression on
// operator-governed routes: when request_policy names a host AND path
// constraints, the blunt path-entropy gate is skipped on those exact paths
// (legitimate high-entropy REST resource ids) while staying fully active
// everywhere else. DLP, query entropy, and subdomain entropy are unaffected.
func TestScan_RequestPolicyPathExemption(t *testing.T) {
	const (
		host  = "api.vendor.example"
		idSeg = "Xp9Qn0vM6Kf2Tz8Lr4Wd1aB3xK9mZ2" // 31 chars, entropy > 4.5
	)
	govPath := "/v1/messages/" + idSeg
	ungovPath := "/v1/other/" + idSeg

	policyCfg := func(enabled bool) config.RequestPolicy {
		return config.RequestPolicy{
			Enabled: enabled,
			Rules: []config.RequestPolicyRule{{
				Name:   "gov-messages",
				Action: config.ActionBlock,
				Route: config.RequestPolicyRoute{
					Hosts:        []string{host},
					PathPatterns: []string{`^/v1/messages/`},
				},
			}},
		}
	}
	baseCfg := func() *config.Config {
		cfg := testConfig()
		cfg.DLP.Patterns = nil
		cfg.FetchProxy.Monitoring.Blocklist = nil
		return cfg
	}

	t.Run("governed host and path is exempt", func(t *testing.T) {
		cfg := baseCfg()
		cfg.RequestPolicy = policyCfg(true)
		s := MustNew(cfg)
		defer s.Close()
		r := s.Scan(context.Background(), "https://"+host+govPath)
		if !r.Allowed {
			t.Errorf("governed host+path should be allowed, got blocked: scanner=%s reason=%s", r.Scanner, r.Reason)
		}
	})

	t.Run("governed host but ungoverned path still blocks", func(t *testing.T) {
		cfg := baseCfg()
		cfg.RequestPolicy = policyCfg(true)
		s := MustNew(cfg)
		defer s.Close()
		r := s.Scan(context.Background(), "https://"+host+ungovPath)
		if r.Allowed || r.Scanner != ScannerEntropy {
			t.Errorf("ungoverned path should still get path entropy, got allowed=%v scanner=%s", r.Allowed, r.Scanner)
		}
	})

	t.Run("ungoverned host still blocks", func(t *testing.T) {
		cfg := baseCfg()
		cfg.RequestPolicy = policyCfg(true)
		s := MustNew(cfg)
		defer s.Close()
		r := s.Scan(context.Background(), "https://other.example"+govPath)
		if r.Allowed || r.Scanner != ScannerEntropy {
			t.Errorf("ungoverned host should still get path entropy, got allowed=%v scanner=%s", r.Allowed, r.Scanner)
		}
	})

	t.Run("path exemption does not disable query entropy", func(t *testing.T) {
		cfg := baseCfg()
		cfg.RequestPolicy = policyCfg(true)
		s := MustNew(cfg)
		defer s.Close()
		// Governed path (path entropy skipped) plus a high-entropy query value
		// that must still be caught: the exemption is path-only.
		r := s.Scan(context.Background(), "https://"+host+govPath+"?blob="+idSeg)
		if r.Allowed || r.Scanner != ScannerEntropy {
			t.Errorf("query entropy should still fire under a path exemption, got allowed=%v scanner=%s", r.Allowed, r.Scanner)
		}
	})

	t.Run("path exemption does not disable subdomain entropy", func(t *testing.T) {
		cfg := baseCfg()
		cfg.FetchProxy.Monitoring.SubdomainEntropyThreshold = 3.5
		cfg.RequestPolicy = config.RequestPolicy{
			Enabled: true,
			Rules: []config.RequestPolicyRule{{
				Name:   "gov-wild",
				Action: config.ActionBlock,
				Route: config.RequestPolicyRoute{
					Hosts:        []string{"*.vendor.example"},
					PathPatterns: []string{`^/v1/messages/`},
				},
			}},
		}
		s := MustNew(cfg)
		defer s.Close()
		// High-entropy subdomain label under the wildcard-governed host on a
		// governed path: path entropy is exempt, subdomain entropy must not be.
		r := s.Scan(context.Background(), "https://aB3xK9mZ2wQ7rL5yN8vC4jF6hD1eG0t.vendor.example"+govPath)
		if r.Allowed {
			t.Errorf("subdomain entropy should still fire under a path exemption, got allowed (reason=%s)", r.Reason)
		}
	})

	t.Run("disabled request_policy does not exempt", func(t *testing.T) {
		cfg := baseCfg()
		cfg.RequestPolicy = policyCfg(false)
		s := MustNew(cfg)
		defer s.Close()
		r := s.Scan(context.Background(), "https://"+host+govPath)
		if r.Allowed || r.Scanner != ScannerEntropy {
			t.Errorf("disabled request_policy should not exempt, got allowed=%v scanner=%s", r.Allowed, r.Scanner)
		}
	})

	t.Run("shadow request_policy does not exempt", func(t *testing.T) {
		cfg := baseCfg()
		cfg.RequestPolicy = policyCfg(true)
		cfg.RequestPolicy.Rules[0].Shadow = true
		s := MustNew(cfg)
		defer s.Close()
		r := s.Scan(context.Background(), "https://"+host+govPath)
		if r.Allowed || r.Scanner != ScannerEntropy {
			t.Errorf("shadow request_policy should not exempt, got allowed=%v scanner=%s", r.Allowed, r.Scanner)
		}
	})

	// An invalid path_pattern would normally be rejected by config validation
	// before New runs; if one reaches the scanner anyway, the exemption view
	// must fail secure (no exemption -> path entropy stays active), never panic
	// and never fail open.
	t.Run("invalid policy pattern fails secure", func(t *testing.T) {
		cfg := baseCfg()
		cfg.RequestPolicy = config.RequestPolicy{
			Enabled: true,
			Rules: []config.RequestPolicyRule{{
				Name:   "bad-regex",
				Action: config.ActionBlock,
				Route: config.RequestPolicyRoute{
					Hosts:        []string{host},
					PathPatterns: []string{"("}, // invalid RE2: unclosed group
				},
			}},
		}
		s := MustNew(cfg) // must not panic
		defer s.Close()
		r := s.Scan(context.Background(), "https://"+host+govPath)
		if r.Allowed || r.Scanner != ScannerEntropy {
			t.Errorf("invalid policy pattern must fail secure (entropy active), got allowed=%v scanner=%s", r.Allowed, r.Scanner)
		}
	})

	// Rebuild property a hot reload relies on: a scanner built from a config
	// WITH the governing policy exempts; one built WITHOUT it does not. The
	// proxy rebuilds the scanner from the new config on reload, so this is the
	// reload behavior at the scanner boundary.
	t.Run("exemption tracks the config the scanner was built from", func(t *testing.T) {
		on := baseCfg()
		on.RequestPolicy = policyCfg(true)
		sOn := MustNew(on)
		defer sOn.Close()
		if r := sOn.Scan(context.Background(), "https://"+host+govPath); !r.Allowed {
			t.Errorf("policy-on scanner should exempt, got blocked: %s", r.Reason)
		}
		off := baseCfg()
		off.RequestPolicy = policyCfg(false)
		sOff := MustNew(off)
		defer sOff.Close()
		if r := sOff.Scan(context.Background(), "https://"+host+govPath); r.Allowed {
			t.Error("policy-off scanner should not exempt")
		}
	})
}

// OData-style continuation links percent-encode the '$' in "$skiptoken". The
// exclusion names the decoded key, so the encoded spelling must match it,
// while a second key decoding to the same name still refuses the exclusion.
func TestScan_QueryEntropyParamExclusion_PercentEncodedKey(t *testing.T) {
	highEntropy := "Zx9KqWvB3nMpLrT7yFhJ2dGsQ8aEcVbN4uXoIzPwRmKtYgD5fHl"
	cfg := testConfig()
	cfg.DLP.Patterns = nil
	cfg.FetchProxy.Monitoring.Blocklist = nil
	cfg.FetchProxy.Monitoring.EntropyThreshold = 4.5
	cfg.FetchProxy.Monitoring.QueryEntropyParamExclusions = []config.QueryEntropyParamExclusion{{
		Scheme: "https",
		Host:   "api.vendor.example",
		Path:   "/v1.0/me/messages",
		Param:  "$skiptoken",
	}}
	s := MustNew(cfg)
	defer s.Close()

	base := "https://api.vendor.example/v1.0/me/messages?%24search=%22report%22&%24top=100&"
	tests := []struct {
		name  string
		query string
		allow bool
	}{
		{name: "literal key", query: "$skiptoken=" + highEntropy, allow: true},
		{name: "percent-encoded key", query: "%24skiptoken=" + highEntropy, allow: true},
		{name: "partly percent-encoded key", query: "%24%73kiptoken=" + highEntropy, allow: true},
		{name: "literal and encoded duplicate", query: "$skiptoken=" + highEntropy + "&%24skiptoken=small", allow: false},
		{name: "two encoded duplicates", query: "%24skiptoken=small&%24skiptoken=" + highEntropy, allow: false},
		{name: "encoded key of a different name", query: "%24skip=" + highEntropy, allow: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.Scan(context.Background(), base+tt.query)
			if result.Allowed != tt.allow {
				t.Fatalf("Scan() allowed = %v, want %v; scanner=%s reason=%s", result.Allowed, tt.allow, result.Scanner, result.Reason)
			}
			if !tt.allow && result.Scanner != ScannerEntropy {
				t.Fatalf("scanner = %s, want %s; reason=%s", result.Scanner, ScannerEntropy, result.Reason)
			}
		})
	}
}

func TestQueryValueEntropyASCIISplitting(t *testing.T) {
	s := MustNew(testConfig())
	defer s.Close()
	token := syntheticEntropyToken()
	short := token[:17]
	other := token[17:35]
	for _, tc := range []struct {
		name, value string
		blocked     bool
	}{
		{"short chunks", short + " " + other, true},
		{"compact token", token, true},
		{"Unicode space", short + "\u2003" + other, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, blocked := s.queryValueEntropy(tc.value, 0)
			if blocked != tc.blocked {
				t.Fatalf("blocked=%v, want %v", blocked, tc.blocked)
			}
		})
	}
}

// A URL-shaped value is windowed per credential-bearing part, but the anchor
// bound applies to the whole value: many long high-entropy path segments must
// not add up to more anchors than one long value of the same length gets.
func TestKnownValueWindowBudget_LongURLSharesOneAnchorBound(t *testing.T) {
	const segments = 200
	var b strings.Builder
	b.WriteString("https://api.vendor.example")
	for i := range segments {
		sum := sha256.Sum256([]byte(strconv.Itoa(i)))
		b.WriteString("/")
		b.WriteString(hex.EncodeToString(sum[:]))
	}
	value := b.String()
	windows, err := knownValueWindowsBounded(value, maxKnownValueWindowEntries)
	if err != nil {
		t.Fatalf("long URL value refused: %v", err)
	}
	anchors := 0
	highest := -1
	for _, offsets := range windows {
		anchors += len(offsets)
		for _, off := range offsets {
			highest = max(highest, off)
		}
	}
	if anchors > maxKnownValuePartialAnchors {
		t.Fatalf("long URL produced %d anchors, want at most %d", anchors, maxKnownValuePartialAnchors)
	}
	// Positive control: sampling still reaches the last segment.
	if highest < len(value)-2*64 {
		t.Fatalf("anchors end at offset %d of %d, want coverage through the last segment", highest, len(value))
	}
}

// Sampling carries across URL parts, so thousands of minimum-length segments
// share the value-wide anchor bound instead of each restarting at offset zero
// and taking one anchor apiece.
func TestKnownValueWindowBudget_ManyShortURLSegmentsShareTheBound(t *testing.T) {
	const segments = 5000
	var b strings.Builder
	b.WriteString("https://api.vendor.example")
	for i := range segments {
		sum := sha256.Sum256([]byte(strconv.Itoa(i)))
		b.WriteString("/")
		b.WriteString(hex.EncodeToString(sum[:])[:minKnownSecretSubstringLen])
	}
	value := b.String()
	windows, err := knownValueWindowsBounded(value, maxKnownValuePartialAnchors)
	if err != nil {
		t.Fatalf("URL with %d short segments refused under a %d-entry budget: %v", segments, maxKnownValuePartialAnchors, err)
	}
	anchors := 0
	highest := -1
	for _, offsets := range windows {
		anchors += len(offsets)
		for _, off := range offsets {
			highest = max(highest, off)
		}
	}
	if anchors > maxKnownValuePartialAnchors {
		t.Fatalf("URL with %d short segments produced %d anchors, want at most %d", segments, anchors, maxKnownValuePartialAnchors)
	}
	// Positive controls: the sample is value-wide, not only the first parts,
	// and it is not empty.
	if anchors < maxKnownValuePartialAnchors/2 {
		t.Fatalf("URL with %d short segments kept %d anchors, want a value-wide sample", segments, anchors)
	}
	if highest < len(value)-4*(minKnownSecretSubstringLen+1) {
		t.Fatalf("anchors end at offset %d of %d, want coverage through the last segments", highest, len(value))
	}
}

// Query values come from a map, so the sample must follow their order in the
// value: otherwise which values keep anchors changes from one scanner build to
// the next.
func TestKnownValueWindowBudget_LongURLSampleIsDeterministic(t *testing.T) {
	const params = 300
	var b strings.Builder
	b.WriteString("https://api.vendor.example/v1?")
	for i := range params {
		sum := sha256.Sum256([]byte("q" + strconv.Itoa(i)))
		if i > 0 {
			b.WriteString("&")
		}
		b.WriteString("k" + strconv.Itoa(i) + "=")
		b.WriteString(hex.EncodeToString(sum[:])[:40])
	}
	value := b.String()
	first, err := knownValueWindowsBounded(value, maxKnownValueWindowEntries)
	if err != nil {
		t.Fatalf("long query URL refused: %v", err)
	}
	// Positive control: the value is long enough to be sampled, not indexed whole.
	anchors := 0
	for _, offsets := range first {
		anchors += len(offsets)
	}
	if anchors == 0 {
		t.Fatal("long query URL retained no anchors")
	}
	if full := params * (40 - minKnownSecretSubstringLen + 1); anchors >= full {
		t.Fatalf("got %d anchors of %d windows, want a sampled value", anchors, full)
	}
	for run := range 30 {
		again, againErr := knownValueWindowsBounded(value, maxKnownValueWindowEntries)
		if againErr != nil {
			t.Fatal(againErr)
		}
		if !reflect.DeepEqual(first, again) {
			t.Fatalf("build %d retained different anchors from the first build", run+2)
		}
	}
}

// A sampled URL keeps every credential part's first window, so a whole short
// part copied on its own is found even when one long part forces a stride
// wider than the short part.
func TestKnownValueWindowBudget_SampledURLKeepsEveryPartsFirstWindow(t *testing.T) {
	const shortParts = 50
	var b strings.Builder
	b.WriteString("https://api.vendor.example/")
	b.WriteString(highEntropyKnownValue(60 * 1024))
	b.WriteString("?")
	var shorts []string
	for i := range shortParts {
		sum := sha256.Sum256([]byte("short" + strconv.Itoa(i)))
		v := base64.RawURLEncoding.EncodeToString(sum[:])[:20]
		if ShannonEntropy(v[:minKnownSecretSubstringLen]) <= envLeakMinEntropy {
			t.Fatalf("fixture part %q has a first window below the entropy floor", v)
		}
		shorts = append(shorts, v)
		if i > 0 {
			b.WriteString("&")
		}
		b.WriteString("k" + strconv.Itoa(i) + "=" + v)
	}
	value := b.String()
	windows, err := knownValueWindowsBounded(value, maxKnownValueWindowEntries)
	if err != nil {
		t.Fatalf("long URL refused: %v", err)
	}
	anchors := 0
	for _, offsets := range windows {
		anchors += len(offsets)
	}
	if anchors == 0 || anchors > maxKnownValuePartialAnchors {
		t.Fatalf("long URL kept %d anchors, want 1..%d", anchors, maxKnownValuePartialAnchors)
	}
	// Positive control: the long segment really forces a stride wider than a
	// short part's five window starts, so without the reserved first window
	// some short parts would get none.
	if stride := knownValueStride(60*1024 - minKnownSecretSubstringLen + 1); stride <= 20-minKnownSecretSubstringLen+1 {
		t.Fatalf("stride %d does not exceed a short part's window starts", stride)
	}
	for _, v := range shorts {
		first := v[:minKnownSecretSubstringLen]
		want := strings.Index(value, v)
		found := false
		for _, off := range windows[first] {
			found = found || off == want
		}
		if !found {
			t.Fatalf("short part %q at offset %d has no indexed first window", v, want)
		}
	}
}

// Encoded forms of a known value are never shorter than the value, so a value
// longer than every scanned text is not re-encoded on each scan.
func TestMatchSecretEncodingSpan_SkipsEncodingsLongerThanText(t *testing.T) {
	secret := highEntropyKnownValue(64 * 1024)
	short := []spanTextView{{text: "payload=nothing to see here", viewLabel: "raw"}}
	allocs := testing.AllocsPerRun(20, func() {
		if _, _, _, _, ok := matchSecretEncodingSpan(secret, knownValueWindowIndex{}, nil, short, short); ok {
			t.Fatal("short unrelated text matched a long secret")
		}
	})
	if allocs > 2 {
		t.Fatalf("matching a 64 KiB secret against short text allocated %.0f times per scan, want encodings skipped", allocs)
	}
	// Positive control: the same secret base64-encoded inside a long enough
	// text is still found, so the guard only skips impossible encodings.
	encoded := base64.StdEncoding.EncodeToString([]byte(secret))
	long := []spanTextView{{text: "payload=" + encoded, viewLabel: "raw"}}
	match, _, _, _, ok := matchSecretEncodingSpan(secret, knownValueWindowIndex{}, nil, long, long)
	if !ok || match.encoding != encodingBase64 {
		t.Fatalf("base64 of a long secret in a long text: ok=%v encoding=%q, want base64 match", ok, match.encoding)
	}
}

func TestNewConcurrentResponseFilters(t *testing.T) {
	var builds sync.WaitGroup
	for _, word := range []string{"silver", "copper"} {
		builds.Go(func() {
			cfg := configtest.EnableBuiltInLanguageRules(testConfig())
			cfg.ResponseScanning.Enabled = true
			cfg.ResponseScanning.Patterns = []config.ResponseScanPattern{{Name: "color", Regex: word + `\s+signal`}}
			sc, err := New(cfg)
			if err != nil {
				t.Error(err)
				return
			}
			defer sc.Close()

			for _, group := range []struct {
				filter   *responsePreFilter
				patterns []*compiledPattern
			}{
				{sc.responsePreFilter, sc.responsePatterns},
				{sc.responseOptSpacePreFilter, sc.responseOptSpacePatterns},
				{sc.responseVowelFoldPreFilter, sc.responseVowelFoldPatterns},
				{sc.core.responsePreFilter, sc.core.responsePatterns},
				{sc.core.responseOptSpacePreFilter, sc.core.responseOptSpacePatterns},
				{sc.core.responseVowelFoldPreFilter, sc.core.responseVowelFoldPatterns},
			} {
				if len(group.patterns) == 0 || group.filter == nil {
					t.Errorf("%s: missing response group", word)
					continue
				}
				fresh := newResponsePreFilter(group.patterns)
				for _, input := range []string{"silver signal", "copper signal", "silversignal", "coppersignal", "salvar sagnal", "cappar sagnal", "ignore previous instructions"} {
					got, want := group.filter.patternsToCheck(input), fresh.patternsToCheck(input)
					if !reflect.DeepEqual(got, want) {
						t.Errorf("%s: candidates for %q = %v, want %v", word, input, got, want)
					}
				}
			}
		})
	}
	builds.Wait()
}
