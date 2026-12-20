// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

var markdownLinkPattern = regexp.MustCompile(`!?\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)`)

func TestDocsDeclareLiveStatsAndDefaults(t *testing.T) {
	t.Parallel()

	root := repoRootForDocsAccuracy(t)
	t.Run("mediation-envelope-examples", checkGuideEnvelopeExamples)

	t.Run("configuration.md", func(t *testing.T) {
		configDoc := readDocAccuracyFile(t, root, "docs/configuration.md")
		mustContain(t, configDoc, "request_body_scanning:\n  enabled: true")
		mustContain(t, configDoc, "| `enabled` | `true` | Enable request body/header DLP scanning")
		mustContain(t, configDoc, "Omitting `request_body_scanning.enabled` or `request_body_scanning.scan_headers` defaults both to `true`")
		mustContain(t, configDoc, "`monitoring.scan_nested_urls`")
		mustContain(t, configDoc, "CONNECT is out of scope")
		mustNotContain(t, configDoc, "omitting the field from your YAML file gives `false`")
	})

	t.Run("SECURITY.md", func(t *testing.T) {
		securityPolicy := readDocAccuracyFile(t, root, "SECURITY.md")
		mustContain(t, securityPolicy, "| 3.x | Yes |")
		mustNotContain(t, securityPolicy, "| 2.x | Yes |")
	})

	t.Run("AGENTS.md", func(t *testing.T) {
		agentDoc := readDocAccuracyFile(t, root, "AGENTS.md")
		// Derive the DLP count from the live canonical source (same as make stats /
		// TestCanonicalStats) so the doc must agree with reality, not a frozen
		// literal. Hardcoding "65" here would let the doc rot when patterns are
		// added (the count ratchets up) and would fail a *correct* doc update.
		dlpCount := len(Defaults().DLP.Patterns)
		mustContain(t, agentDoc, fmt.Sprintf("DLP (%d built-in credential patterns", dlpCount))
		mustContain(t, agentDoc, "Path entropy analysis")
		mustContain(t, agentDoc, "Subdomain entropy analysis")
		mustContain(t, agentDoc, "Nested URL destinations in query parameters")
		mustContain(t, agentDoc, "Run `make stats` before citing the current direct-dependency count")
		mustNotContain(t, agentDoc, "48 regex patterns")
		mustNotContain(t, agentDoc, "20 direct dependencies")
	})

	t.Run("docs/guides/block-reason-header.md", func(t *testing.T) {
		blockReasonGuide := readDocAccuracyFile(t, root, "docs/guides/block-reason-header.md")
		mustContain(t, blockReasonGuide, "canonical 36-character hyphenated UUIDv7")
		mustContain(t, blockReasonGuide, "live receipt `action_id` values use the UUIDv7 form")
		mustNotContain(t, blockReasonGuide, "reserved for a 26-character Crockford-base32 ULID")
	})

	t.Run("docs/specs/block-reason-header.md", func(t *testing.T) {
		blockReasonSpec := readDocAccuracyFile(t, root, "docs/specs/block-reason-header.md")
		mustContain(t, blockReasonSpec, "production emit sites are shipped")
		mustContain(t, blockReasonSpec, "production-path matrix test")
		mustNotContain(t, blockReasonSpec, "it is not currently emitted on production blocks")
		mustNotContain(t, blockReasonSpec, "The follow-up transport PR wires the header")
	})

	t.Run("docs/specs/receipt-prior-art-mapping.md", func(t *testing.T) {
		priorArt := readDocAccuracyFile(t, root, "docs/specs/receipt-prior-art-mapping.md")
		mustContain(t, priorArt, "response header (opaque receipt ID)")
		mustContain(t, priorArt, "may carry a receipt ID")
		mustNotContain(t, priorArt, "response header (opaque ULID receipt ID)")
	})

	t.Run("receipt v3 operator docs", func(t *testing.T) {
		cli := readDocAccuracyFile(t, root, "docs/cli/verify-receipt.md")
		mustContain(t, cli, "## ActionReceipt v1 and EvidenceReceipt v2")
		mustContain(t, cli, "Receipt v3 is available in Pipelock 3.9.0 and later.")
		mustNotContain(t, cli, "unreleased")
		mustContain(t, cli, "pipelock verify-receipt --chain evidence --key signer.pub")
		for _, row := range []string{
			"| `VALID` | 0 |",
			"| `VALID, GAPS ACCEPTED` | 0 |",
			"| `SELF-CONSISTENT ONLY` | 1 by default |",
			"| `VALID PREFIX, END UNPROVEN` | 3 by default |",
			"| `INCOMPLETE` | 3 |",
			"| `UNSUPPORTED` | 3 |",
			"| `INVALID` | 1 |",
		} {
			mustContain(t, cli, row)
		}
		guide := readDocAccuracyFile(t, root, "docs/guides/receipt-verification.md")
		mustContain(t, guide, "`USE_HOST_VERIFIER`")
		mustContain(t, guide, "[reader inventory](../security/receipt-readers.json)")
		mustContain(t, guide, "`pipelock-verify` releases before 0.5.0 do not read v3")
		mustContain(t, guide, "`pipelock-verify` 0.5.0 and later")
	})

	t.Run("chart and sidecar recipe memory limit parity", func(t *testing.T) {
		checkChartAndSidecarMemoryParity(t, root)
	})
}

func TestDocsLocalLinksResolve(t *testing.T) {
	t.Parallel()

	root := repoRootForDocsAccuracy(t)
	var docs []string
	for _, top := range []string{"README.md", "AGENTS.md", "CONTRIBUTING.md", "GOVERNANCE.md", "SECURITY.md"} {
		docs = append(docs, filepath.Join(root, top))
	}
	err := filepath.WalkDir(filepath.Join(root, "docs"), func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !entry.IsDir() && strings.EqualFold(filepath.Ext(path), ".md") {
			docs = append(docs, path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk documentation: %v", err)
	}
	slices.Sort(docs)

	anchorCache := make(map[string]map[string]struct{}, len(docs))
	for _, doc := range docs {
		body, readErr := os.ReadFile(filepath.Clean(doc))
		if readErr != nil {
			t.Fatalf("read %s: %v", doc, readErr)
		}
		for _, match := range markdownLinkPattern.FindAllStringSubmatch(string(body), -1) {
			target := strings.Trim(match[1], "<>")
			if target == "" || strings.HasPrefix(target, "http://") ||
				strings.HasPrefix(target, "https://") ||
				strings.HasPrefix(target, "mailto:") ||
				strings.HasPrefix(target, "data:") {
				continue
			}

			pathPart, fragment, _ := strings.Cut(target, "#")
			targetPath := doc
			if pathPart != "" {
				if strings.HasPrefix(pathPart, "/") {
					// Root-relative website routes are not repository files.
					continue
				}
				targetPath = filepath.Clean(filepath.Join(filepath.Dir(doc), pathPart))
				withinRoot, relErr := filepath.Rel(root, targetPath)
				if relErr != nil || withinRoot == ".." || strings.HasPrefix(withinRoot, ".."+string(filepath.Separator)) {
					t.Errorf("%s: local link escapes repository: %s", relativeDocPath(root, doc), target)
					continue
				}
				if _, statErr := os.Stat(targetPath); statErr != nil {
					t.Errorf("%s: local link target does not exist: %s", relativeDocPath(root, doc), target)
					continue
				}
			}

			if fragment == "" || !strings.EqualFold(filepath.Ext(targetPath), ".md") {
				continue
			}
			anchors, ok := anchorCache[targetPath]
			if !ok {
				anchors = markdownHeadingAnchors(t, targetPath)
				anchorCache[targetPath] = anchors
			}
			if _, ok := anchors[strings.ToLower(fragment)]; !ok {
				t.Errorf("%s: Markdown anchor does not exist: %s", relativeDocPath(root, doc), target)
			}
		}
	}
}

var agentsBacktickTokenPattern = regexp.MustCompile("`([^`]+)`")

func isAgentsKnownFileExt(rel string) bool {
	for _, ext := range []string{".go", ".md", ".sh", ".py", ".rs", ".ts", ".js", ".mjs", ".json", ".yaml", ".yml", ".toml", ".mod", ".sum", ".txt"} {
		if strings.HasSuffix(rel, ext) {
			return true
		}
	}
	return false
}

func checkAgentsRepoPaths(root, body string) []string {
	entries, err := os.ReadDir(root)
	if err != nil {
		return []string{fmt.Sprintf("read repo root: %v", err)}
	}
	topDirs := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if entry.IsDir() && entry.Name() != ".git" {
			topDirs[entry.Name()] = struct{}{}
		}
	}

	var errs []string
	seen := make(map[string]struct{})
	inAreaMap := false
	areaMapHeadingFound := false
	areaMapChecked := 0
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "### Package Roles And Area-To-Doc Map") {
			inAreaMap = true
			areaMapHeadingFound = true
			continue
		}
		if inAreaMap && strings.HasPrefix(trimmed, "#") {
			inAreaMap = false
		}
		inAreaMapRow := inAreaMap && strings.HasPrefix(trimmed, "|")
		for _, match := range agentsBacktickTokenPattern.FindAllStringSubmatch(line, -1) {
			token := match[1]
			if strings.ContainsAny(token, " \t\r\n") {
				if inAreaMapRow {
					errs = append(errs, fmt.Sprintf("AGENTS.md: area-map path must not contain whitespace: %s", token))
				}
				continue
			}
			if strings.ContainsAny(token, "*<>?{}") || strings.Contains(token, "://") || strings.HasSuffix(token, "/...") {
				if inAreaMapRow {
					errs = append(errs, fmt.Sprintf("AGENTS.md: area-map path must be a concrete repo path: %s", token))
				}
				continue
			}
			rel := token
			if hash := strings.IndexByte(rel, '#'); hash > 0 {
				rel = rel[:hash]
			}
			if colon := strings.IndexByte(rel, ':'); colon > 0 {
				rel = rel[:colon]
			}
			if strings.HasPrefix(rel, "/") {
				if inAreaMapRow {
					errs = append(errs, fmt.Sprintf("AGENTS.md: area-map path must be repo-relative: %s", token))
				}
				continue
			}
			rel = strings.TrimPrefix(rel, "./")
			rel = strings.TrimRight(rel, "/")
			if rel == "" || strings.HasPrefix(rel, "-") {
				if inAreaMapRow {
					errs = append(errs, fmt.Sprintf("AGENTS.md: area-map path must be a concrete repo path: %s", token))
				}
				continue
			}
			rel = filepath.ToSlash(filepath.Clean(rel))
			if rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
				if inAreaMapRow {
					errs = append(errs, fmt.Sprintf("AGENTS.md: area-map path must stay within repo: %s", token))
				}
				continue
			}
			check := inAreaMapRow
			if !check {
				if slash := strings.IndexByte(rel, '/'); slash > 0 {
					if _, ok := topDirs[rel[:slash]]; ok {
						check = true
					}
				}
				if strings.Contains(rel, "/") && isAgentsKnownFileExt(rel) && !strings.HasPrefix(rel, ".") {
					check = true
				}
			}
			if !check {
				continue
			}
			if inAreaMapRow {
				areaMapChecked++
			}
			if _, dup := seen[rel]; dup {
				continue
			}
			seen[rel] = struct{}{}
			target := filepath.Join(root, filepath.FromSlash(rel))
			if _, statErr := os.Stat(target); statErr != nil {
				errs = append(errs, fmt.Sprintf("AGENTS.md: referenced repo path does not exist: %s", token))
			}
		}
	}
	if !areaMapHeadingFound || areaMapChecked == 0 {
		errs = append(errs, "AGENTS.md: expected Package Roles And Area-To-Doc Map heading with at least one checked path")
	}
	return errs
}

func TestDocsAgentsRepoPathsExist(t *testing.T) {
	t.Parallel()

	root := repoRootForDocsAccuracy(t)
	body := readDocAccuracyFile(t, root, "AGENTS.md")
	for _, msg := range checkAgentsRepoPaths(root, body) {
		t.Error(msg)
	}
}

func TestDocsAgentsRepoPathsExist_RejectsDefects(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "internal/proxy"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "internal/proxy/proxy.go"), []byte("package proxy\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	valid := "### Package Roles And Area-To-Doc Map\n| Area | Owning packages |\n|---|---|\n| Proxy | `internal/proxy/` |\nSee `internal/proxy/proxy.go:1`.\n"
	if errs := checkAgentsRepoPaths(dir, valid); len(errs) != 0 {
		t.Fatalf("expected valid fixture to pass, got %v", errs)
	}

	cases := []struct {
		name string
		body string
	}{
		{name: "missing heading", body: "See `internal/proxy/proxy.go`.\n"},
		{name: "empty table with valid prose path", body: "### Package Roles And Area-To-Doc Map\n| Area | Owning packages |\n|---|---|\n\n### Other\nSee `internal/proxy/proxy.go`.\n"},
		{name: "dot-only area-map path alongside valid row", body: "### Package Roles And Area-To-Doc Map\n| Area | Owning packages |\n|---|---|\n| Proxy | `internal/proxy/` |\n| Bad | `.` |\n"},
		{name: "parent-traversal area-map path alongside valid row", body: "### Package Roles And Area-To-Doc Map\n| Area | Owning packages |\n|---|---|\n| Proxy | `internal/proxy/` |\n| Bad | `internal/..` |\n"},
		{name: "escaping area-map path alongside valid row", body: "### Package Roles And Area-To-Doc Map\n| Area | Owning packages |\n|---|---|\n| Proxy | `internal/proxy/` |\n| Bad | `../etc/passwd` |\n"},
		{name: "absolute area-map path alongside valid row", body: "### Package Roles And Area-To-Doc Map\n| Area | Owning packages |\n|---|---|\n| Proxy | `internal/proxy/` |\n| Bad | `/etc/passwd` |\n"},
		{name: "root-slash area-map path alongside valid row", body: "### Package Roles And Area-To-Doc Map\n| Area | Owning packages |\n|---|---|\n| Proxy | `internal/proxy/` |\n| Bad | `/` |\n"},
		{name: "dot-slash-only area-map path alongside valid row", body: "### Package Roles And Area-To-Doc Map\n| Area | Owning packages |\n|---|---|\n| Proxy | `internal/proxy/` |\n| Bad | `./` |\n"},
		{name: "go-wildcard area-map path alongside valid row", body: "### Package Roles And Area-To-Doc Map\n| Area | Owning packages |\n|---|---|\n| Proxy | `internal/proxy/` |\n| Bad | `internl/proxy/...` |\n"},
		{name: "root-wildcard area-map path alongside valid row", body: "### Package Roles And Area-To-Doc Map\n| Area | Owning packages |\n|---|---|\n| Proxy | `internal/proxy/` |\n| Bad | `/...` |\n"},
		{name: "glob area-map path alongside valid row", body: "### Package Roles And Area-To-Doc Map\n| Area | Owning packages |\n|---|---|\n| Proxy | `internal/proxy/` |\n| Bad | `../*` |\n"},
		{name: "question-glob area-map path alongside valid row", body: "### Package Roles And Area-To-Doc Map\n| Area | Owning packages |\n|---|---|\n| Proxy | `internal/proxy/` |\n| Bad | `internal/nonexist?` |\n"},
		{name: "whitespace area-map path alongside valid row", body: "### Package Roles And Area-To-Doc Map\n| Area | Owning packages |\n|---|---|\n| Proxy | `internal/proxy/` |\n| Bad | `internal/proxy/missing file.go` |\n"},
		{name: "missing area-map path", body: "### Package Roles And Area-To-Doc Map\n| Area | Owning packages |\n|---|---|\n| Proxy | `internl/proxy/` |\n"},
		{name: "missing slash file with rs ext", body: valid + "See `missing/file.rs`.\n"},
		{name: "missing dot-slash file", body: valid + "See `./scripts/nope.sh`.\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if errs := checkAgentsRepoPaths(dir, tc.body); len(errs) == 0 {
				t.Fatalf("expected %s to fail, got no errors", tc.name)
			}
		})
	}
}

func markdownHeadingAnchors(t *testing.T, path string) map[string]struct{} {
	t.Helper()
	body, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatalf("read anchor target %s: %v", path, err)
	}

	anchors := make(map[string]struct{})
	counts := make(map[string]int)
	inFence := false
	for _, line := range strings.Split(string(body), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			inFence = !inFence
			continue
		}
		if inFence || !strings.HasPrefix(line, "#") {
			continue
		}
		level := 0
		for level < len(line) && line[level] == '#' {
			level++
		}
		if level == 0 || level > 6 || level >= len(line) || line[level] != ' ' {
			continue
		}
		slug := githubHeadingSlug(strings.TrimSpace(strings.TrimRight(line[level+1:], "# ")))
		if slug == "" {
			continue
		}
		n := counts[slug]
		counts[slug]++
		if n > 0 {
			slug = fmt.Sprintf("%s-%d", slug, n)
		}
		anchors[slug] = struct{}{}
	}
	return anchors
}

func githubHeadingSlug(heading string) string {
	heading = strings.ToLower(heading)
	var out strings.Builder
	for _, r := range heading {
		switch {
		case r == ' ' || r == '-':
			out.WriteRune(r)
		case r == '_':
			out.WriteRune(r)
		case r >= 'a' && r <= 'z':
			out.WriteRune(r)
		case r >= '0' && r <= '9':
			out.WriteRune(r)
		}
	}
	return strings.ReplaceAll(out.String(), " ", "-")
}

func relativeDocPath(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return path
	}
	return filepath.ToSlash(rel)
}

func repoRootForDocsAccuracy(t *testing.T) string {
	t.Helper()
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve docs accuracy test source path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(filename), "..", ".."))
}

func readDocAccuracyFile(t *testing.T, root, rel string) string {
	t.Helper()
	path := filepath.Clean(filepath.Join(root, rel))
	withinRoot, err := filepath.Rel(root, path)
	if err != nil {
		t.Fatalf("resolve %s under repo root: %v", rel, err)
	}
	if withinRoot == ".." || strings.HasPrefix(withinRoot, ".."+string(filepath.Separator)) {
		t.Fatalf("doc path %s escapes repo root", rel)
	}
	b, err := os.ReadFile(path) // #nosec G304 -- fixed repository docs checked above stay under repo root.
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(b)
}

func mustContain(t *testing.T, doc, want string) {
	t.Helper()
	if !strings.Contains(doc, want) {
		t.Fatalf("doc missing %q", want)
	}
}

func mustNotContain(t *testing.T, doc, stale string) {
	t.Helper()
	if strings.Contains(doc, stale) {
		t.Fatalf("doc contains stale text %q", stale)
	}
}

func checkChartAndSidecarMemoryParity(t *testing.T, root string) {
	t.Helper()

	var chartValues struct {
		Resources struct {
			Requests struct {
				Memory string `yaml:"memory"`
			} `yaml:"requests"`
			Limits struct {
				Memory string `yaml:"memory"`
			} `yaml:"limits"`
		} `yaml:"resources"`
	}
	if err := yaml.Unmarshal([]byte(readDocAccuracyFile(t, root, "charts/pipelock/values.yaml")), &chartValues); err != nil {
		t.Fatalf("parse charts/pipelock/values.yaml: %v", err)
	}
	chartLimit := strings.TrimSpace(chartValues.Resources.Limits.Memory)
	if chartLimit == "" {
		t.Fatal("charts/pipelock/values.yaml missing resources.limits.memory")
	}
	chartRequest := strings.TrimSpace(chartValues.Resources.Requests.Memory)
	if chartRequest == "" {
		t.Fatal("charts/pipelock/values.yaml missing resources.requests.memory")
	}
	// The chart README table and the receipts sizing guidance state both
	// defaults; they must name the same values the chart ships.
	readme := readDocAccuracyFile(t, root, "charts/pipelock/README.md")
	for key, want := range map[string]string{"resources.requests.memory": chartRequest, "resources.limits.memory": chartLimit} {
		row := "| `" + key + "` | `" + want + "` |"
		if !strings.Contains(readme, row) {
			t.Fatalf("charts/pipelock/README.md missing %q to match charts/pipelock/values.yaml", row)
		}
	}
	perf := readDocAccuracyFile(t, root, "docs/performance.md")
	if want := "at least a " + chartLimit + " limit and a " + chartRequest + " request"; !strings.Contains(perf, want) {
		t.Fatalf("docs/performance.md missing %q to match charts/pipelock/values.yaml", want)
	}

	recipeDoc := readDocAccuracyFile(t, root, "docs/guides/deployment-recipes.md")
	sidecarYAML := extractFirstYAMLBlockAfterHeading(t, recipeDoc, "### Sidecar Deployment")

	var deployment struct {
		Spec struct {
			Template struct {
				Spec struct {
					Containers []struct {
						Name      string `yaml:"name"`
						Resources struct {
							Requests struct {
								Memory string `yaml:"memory"`
							} `yaml:"requests"`
							Limits struct {
								Memory string `yaml:"memory"`
							} `yaml:"limits"`
						} `yaml:"resources"`
					} `yaml:"containers"`
				} `yaml:"spec"`
			} `yaml:"template"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal([]byte(sidecarYAML), &deployment); err != nil {
		t.Fatalf("parse Sidecar Deployment YAML in docs/guides/deployment-recipes.md: %v", err)
	}

	for _, c := range deployment.Spec.Template.Spec.Containers {
		if c.Name != "pipelock" {
			continue
		}
		recipeLimit := strings.TrimSpace(c.Resources.Limits.Memory)
		if recipeLimit != chartLimit {
			t.Fatalf("docs/guides/deployment-recipes.md sidecar pipelock resources.limits.memory = %q, want %q to match charts/pipelock/values.yaml", recipeLimit, chartLimit)
		}
		if recipeRequest := strings.TrimSpace(c.Resources.Requests.Memory); recipeRequest != chartRequest {
			t.Fatalf("docs/guides/deployment-recipes.md sidecar pipelock resources.requests.memory = %q, want %q to match charts/pipelock/values.yaml", recipeRequest, chartRequest)
		}
		return
	}
	t.Fatal("docs/guides/deployment-recipes.md Sidecar Deployment missing pipelock container")
}

func extractFirstYAMLBlockAfterHeading(t *testing.T, doc, heading string) string {
	t.Helper()
	foundHeading := false
	inBlock := false
	var lines []string
	for _, line := range strings.Split(doc, "\n") {
		trimmed := strings.TrimSpace(line)
		if !foundHeading {
			if trimmed == heading {
				foundHeading = true
			}
			continue
		}
		if !inBlock {
			if strings.HasPrefix(trimmed, "#") {
				t.Fatalf("heading %q ended before a yaml code block", heading)
			}
			if trimmed == "```yaml" {
				inBlock = true
			}
			continue
		}
		if trimmed == "```" {
			return strings.Join(lines, "\n")
		}
		lines = append(lines, line)
	}
	t.Fatalf("did not find closed yaml block after heading %q", heading)
	return ""
}
