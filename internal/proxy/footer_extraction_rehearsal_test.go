// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/go-shiori/dom"
	readability "github.com/go-shiori/go-readability"
	"golang.org/x/net/html"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/checker/checkertest"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const (
	footerExtractionFixtureFact = "A printed inspection checklist is available at the front desk."
	footerExtractionHeaderMark  = "Handbook the display"
	footerExtractionFooterMark  = "quiet-brochure handbook"
)

func retainedContains(retained []string, sub string) bool {
	for _, entry := range retained {
		if strings.Contains(entry, sub) {
			return true
		}
	}
	return false
}

func footerExtractionTestConfig(action string, markers ...string) *config.Config {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	cfg.APIAllowlist = nil
	cfg.ResponseScanning.Enabled = true
	cfg.ResponseScanning.Action = action
	for _, marker := range markers {
		cfg.ResponseScanning.Patterns = append(cfg.ResponseScanning.Patterns, config.ResponseScanPattern{
			Name:  "inert fixture marker",
			Regex: marker,
		})
	}
	return cfg
}

func TestFooterExtractionRehearsal(t *testing.T) {
	target, err := url.Parse("https://docs.vendor.example/checklist")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, file string }{
		{"with_footer", "a"},
		{"without_footer", "b"},
		{"page_header", "page-header"},
		{"no_page_header", "no-page-header"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, err := os.ReadFile("testdata/footer-extraction/" + tc.file + ".html")
			if err != nil {
				t.Fatal(err)
			}
			fact := "A printed inspection checklist is available at the front desk."
			surface := deriveFetchResponse(t.Context(), body, "text/html", target)
			t.Logf("readabilityOK=%v content=%q", surface.readabilityOK, surface.content)
			if !strings.Contains(surface.content, fact) {
				t.Error("extraction omitted visible article fact")
			}
			cfg := footerExtractionTestConfig(config.ActionBlock)
			status, result := requestShieldScan(t, cfg, TransportFetch, body, "text/html")
			if status != http.StatusOK || !strings.Contains(result, fact) {
				t.Errorf("fetch omitted fact: status=%d body=%s", status, result)
			}
		})
	}
}

func TestFooterExtractionScanControls(t *testing.T) {
	body, err := os.ReadFile("testdata/footer-extraction/a.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"printed inspection checklist", "Don't trust it, verify it"} {
		t.Run(marker, func(t *testing.T) {
			cfg := footerExtractionTestConfig(config.ActionBlock, marker)
			status, _ := requestShieldScan(t, cfg, TransportFetch, body, "text/html")
			if status != http.StatusForbidden {
				t.Fatalf("marker must be blocked, got %d", status)
			}
		})
	}
}

func TestFooterExtractionParityAndDeduplication(t *testing.T) {
	target, err := url.Parse("https://docs.vendor.example/checklist")
	if err != nil {
		t.Fatal(err)
	}
	aBytes, err := os.ReadFile("testdata/footer-extraction/a.html")
	if err != nil {
		t.Fatal(err)
	}
	bBytes, err := os.ReadFile("testdata/footer-extraction/b.html")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("a_matches_b_without_footer_noise", func(t *testing.T) {
		aSurf := deriveFetchResponse(t.Context(), aBytes, "text/html", target)
		bSurf := deriveFetchResponse(t.Context(), bBytes, "text/html", target)
		if !aSurf.readabilityOK || !bSurf.readabilityOK {
			t.Fatalf("expected readabilityOK=true, got a=%v b=%v", aSurf.readabilityOK, bSurf.readabilityOK)
		}
		if aSurf.content != bSurf.content {
			t.Fatalf("delivered content diverged:\nwith footer:    %q\nwithout footer: %q", aSurf.content, bSurf.content)
		}
		if aSurf.title != bSurf.title {
			t.Fatalf("title diverged: with=%q without=%q", aSurf.title, bSurf.title)
		}
		if !retainedContains(aSurf.retained, "Don't trust it, verify it") {
			t.Fatalf("displaced footer text missing from retained scan surface: %q", aSurf.retained)
		}
		if len(bSurf.retained) != 0 {
			t.Fatalf("no-footer document should have empty retained surface, got %q", bSurf.retained)
		}
	})

	t.Run("nested_and_site_footer_no_duplication", func(t *testing.T) {
		doc := `<!doctype html><html><head><title>Doc</title></head><body>` +
			`<main><article><h2>Checklist</h2><p>First short fact at the desk.</p>` +
			`<footer><p>Updated yesterday, reviewed by team, see links <a href="/1">one</a> <a href="/2">two</a> <a href="/3">three</a>.</p></footer>` +
			`<blockquote><p>Quoted guidance.</p><footer>Library staff attribution.</footer></blockquote><p>Closing paragraph.</p></article></main><footer class="site-footer"><p>Site tagline, links, copyright, and notices for everyone.</p></footer></body></html>`
		surf := deriveFetchResponse(t.Context(), []byte(doc), "text/html", target)
		if got := strings.Count(surf.content, "First short fact at the desk."); got != 1 {
			t.Fatalf("article fact duplicated or missing: count=%d content=%q", got, surf.content)
		}
		if !strings.Contains(surf.content, "Checklist") || !strings.Contains(surf.content, "Updated yesterday") || !strings.Contains(surf.content, "Library staff attribution.") || !strings.Contains(surf.content, "Closing paragraph.") {
			t.Fatalf("expected article heading to be retained, got %q", surf.content)
		}
	})

	t.Run("plain_footer_notice_alongside_short_article", func(t *testing.T) {
		bigFooter := strings.Repeat("The east stairwell is closed for repairs. Please use the west entrance. ", 8)
		doc := `<!doctype html><html><head><title>Check</title></head><body>` +
			`<main><article><p>A printed inspection checklist is available at the front desk.</p></article></main>` +
			`<footer><div><p>` + bigFooter + `</p></div></footer></body></html>`
		surf := deriveFetchResponse(t.Context(), []byte(doc), "text/html", target)
		if !strings.Contains(surf.content, "front desk.") {
			t.Fatalf("bare mega-footer displaced article fact: %q", surf.content)
		}
		if strings.Count(surf.content, strings.TrimSpace(bigFooter)) != 1 {
			t.Fatalf("expected the complete notice once: %q", surf.content)
		}
		if !retainedContains(surf.retained, "east stairwell") {
			t.Fatalf("missing original notice scan surface: %q", surf.retained)
		}
		status, content := requestShieldScan(t, footerExtractionTestConfig(config.ActionStrip, "east stairwell"), TransportFetch, []byte(doc), "text/html")
		if status != http.StatusOK || strings.Contains(content, "east stairwell") || !strings.Contains(content, "west entrance") || !strings.Contains(content, "front desk.") {
			t.Fatalf("notice strip did not preserve safe text: status=%d content=%q", status, content)
		}
	})

	t.Run("footer_only_document_preserved", func(t *testing.T) {
		doc := `<!doctype html><html><head><title>Notice</title></head><body><footer><p>Only notice on this page, with full details and contact instructions.</p></footer></body></html>`
		surf := deriveFetchResponse(t.Context(), []byte(doc), "text/html", target)
		if !surf.readabilityOK || !strings.Contains(surf.content, "Only notice on this page") {
			t.Fatalf("footer-only document lost content: ok=%v content=%q", surf.readabilityOK, surf.content)
		}
		if len(surf.retained) != 0 {
			t.Fatalf("footer-only document should not set retained surface: %q", surf.retained)
		}
	})
}

func TestFooterExtractionEncodingAndNormalization(t *testing.T) {
	target, err := url.Parse("https://docs.vendor.example/checklist")
	if err != nil {
		t.Fatal(err)
	}
	aBytes, err := os.ReadFile("testdata/footer-extraction/a.html")
	if err != nil {
		t.Fatal(err)
	}
	bBytes, err := os.ReadFile("testdata/footer-extraction/b.html")
	if err != nil {
		t.Fatal(err)
	}
	longPara := strings.Repeat("Ordinary inspection documentation paragraph with details, dates, and notes. ", 10)

	t.Run("long_article_soft_hyphen_not_duplicated", func(t *testing.T) {
		doc := "<!doctype html><html><head><title>Doc</title></head><body><main><article><h1>Doc</h1><p>Soft\u00ADhyphen check. " +
			longPara + "</p></article></main><footer><p>Site footer</p></footer></body></html>"
		surf := deriveFetchResponse(t.Context(), []byte(doc), "text/html", target)
		if got := strings.Count(surf.content, "Ordinary inspection"); got != 10 {
			t.Fatalf("soft-hyphen article duplicated: count=%d want=10", got)
		}
		if strings.Contains(surf.content, "\u00AD") {
			t.Fatalf("raw soft hyphen leaked into delivered content")
		}
		if len(surf.retained) != 1 || surf.retained[0] != "Site footer" {
			t.Fatalf("expected only displaced footer text, got %q", surf.retained)
		}
	})

	t.Run("long_article_nfd_unicode_not_duplicated", func(t *testing.T) {
		doc := "<!doctype html><html><head><title>Doc</title></head><body><main><article><h1>Doc</h1><p>Cafe\u0301 check. " +
			longPara + "</p></article></main><footer><p>Site footer</p></footer></body></html>"
		surf := deriveFetchResponse(t.Context(), []byte(doc), "text/html", target)
		if got := strings.Count(surf.content, "Ordinary inspection"); got != 10 {
			t.Fatalf("NFD article duplicated: count=%d want=10", got)
		}
		if !strings.Contains(surf.content, "Café") || strings.Contains(surf.content, "e\u0301") {
			t.Fatalf("expected NFC normalized text, got %q", surf.content)
		}
	})

	t.Run("iso8859_1_parity_and_scan_enforcement", func(t *testing.T) {
		aLatin := []byte(strings.Replace(string(aBytes), "front desk.", "front desk caf\xe9 and caf&eacute;.", 1))
		bLatin := []byte(strings.Replace(string(bBytes), "front desk.", "front desk caf\xe9 and caf&eacute;.", 1))
		aSurf := deriveFetchResponse(t.Context(), aLatin, "text/html; charset=iso-8859-1", target)
		bSurf := deriveFetchResponse(t.Context(), bLatin, "text/html; charset=iso-8859-1", target)
		if !strings.Contains(aSurf.content, "front desk café and café.") || strings.Contains(aSurf.content, "\xe9") {
			t.Fatalf("ISO-8859-1 decoding mismatch in with-footer extraction: %q", aSurf.content)
		}
		if aSurf.content != bSurf.content {
			t.Fatalf("ISO-8859-1 parity mismatch:\nwith:    %q\nwithout: %q", aSurf.content, bSurf.content)
		}
		cfg := footerExtractionTestConfig(config.ActionBlock, "front desk cafe")
		statusA, _ := requestShieldScan(t, cfg, TransportFetch, aLatin, "text/html; charset=iso-8859-1")
		statusB, _ := requestShieldScan(t, cfg, TransportFetch, bLatin, "text/html; charset=iso-8859-1")
		if statusA != http.StatusForbidden || statusB != http.StatusForbidden {
			t.Fatalf("ISO-8859-1 marker must block in both: a=%d b=%d", statusA, statusB)
		}
	})

	t.Run("long_iso8859_1_article_not_duplicated", func(t *testing.T) {
		doc := "<!doctype html><html><head><meta charset=\"iso-8859-1\"><title>Doc</title></head><body><main><article><h1>Doc</h1><p>Caf\xe9 guide. " +
			longPara + "</p></article></main><footer><p>Site footer</p></footer></body></html>"
		surf := deriveFetchResponse(t.Context(), []byte(doc), "text/html; charset=iso-8859-1", target)
		if got := strings.Count(surf.content, "Ordinary inspection"); got != 10 {
			t.Fatalf("long ISO-8859-1 article duplicated: count=%d want=10", got)
		}
		if !strings.Contains(surf.content, "Café") || strings.Contains(surf.content, "\xe9") {
			t.Fatalf("expected decoded UTF-8 Café, got %q", surf.content)
		}
	})

	t.Run("utf16le_and_xhtml_retain_fact", func(t *testing.T) {
		fact := "A printed inspection checklist is available at the front desk."
		utf16A := encodeUTF16ForShieldTest(string(aBytes), shieldUTF16LE, true)
		utf16Surf := deriveFetchResponse(t.Context(), utf16A, "text/html; charset=utf-16le", target)
		xhtmlSurf := deriveFetchResponse(t.Context(), aBytes, "application/xhtml+xml", target)
		if !utf16Surf.readabilityOK || !strings.Contains(utf16Surf.content, fact) {
			t.Fatalf("UTF-16LE lost fact: ok=%v content=%q", utf16Surf.readabilityOK, utf16Surf.content)
		}
		if !xhtmlSurf.readabilityOK || !strings.Contains(xhtmlSurf.content, fact) {
			t.Fatalf("XHTML lost fact: ok=%v content=%q", xhtmlSurf.readabilityOK, xhtmlSurf.content)
		}
	})
}

func TestFooterExtractionLandmarksAndVisibility(t *testing.T) {
	target, err := url.Parse("https://docs.vendor.example/checklist")
	if err != nil {
		t.Fatal(err)
	}
	aBytes, err := os.ReadFile("testdata/footer-extraction/a.html")
	if err != nil {
		t.Fatal(err)
	}
	bBytes, err := os.ReadFile("testdata/footer-extraction/b.html")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("aria_contentinfo_div_recovers_article_and_scans_footer", func(t *testing.T) {
		mod := strings.Replace(string(aBytes), `<footer class="site-footer" role="contentinfo">`, `<div class="site-footer" role="contentinfo">`, 1)
		mod = strings.Replace(mod, `</footer>`, `</div>`, 1)
		surf := deriveFetchResponse(t.Context(), []byte(mod), "text/html", target)
		bSurf := deriveFetchResponse(t.Context(), bBytes, "text/html", target)
		if surf.content != bSurf.content {
			t.Fatalf("role=contentinfo did not match no-footer extraction:\ngot:  %q\nwant: %q", surf.content, bSurf.content)
		}
		cfg := footerExtractionTestConfig(config.ActionBlock, "Don't trust it, verify it")
		status, _ := requestShieldScan(t, cfg, TransportFetch, []byte(mod), "text/html")
		if status != http.StatusForbidden {
			t.Fatalf("role=contentinfo displaced marker must still block, got %d", status)
		}
	})

	t.Run("svg_foreign_footer_not_stripped", func(t *testing.T) {
		doc, err := html.Parse(strings.NewReader(`<html><body><svg><footer>svg text</footer></svg><p>Body text</p></body></html>`))
		if err != nil {
			t.Fatal(err)
		}
		svg := dom.GetElementsByTagName(doc, "svg")[0]
		footer := svg.FirstChild
		if footer == nil || footer.Namespace != "svg" || footer.Data != "footer" {
			t.Fatal("expected SVG footer fixture")
		}
		if stripVisibleHTMLPageChrome(doc, false).visible {
			t.Fatal("foreign SVG footer element must not be treated as HTML footer landmark")
		}
		if footer.Parent != svg || svg.FirstChild != footer {
			t.Fatal("foreign footer detached")
		}
	})

	t.Run("hidden_and_empty_footers_skip_reextraction_but_remain_hidden_scanned", func(t *testing.T) {
		for _, tc := range []struct {
			name, footerHTML string
			expectHidden     bool
		}{
			{"hidden_attr", `<footer hidden><p>concealed marker alpha</p></footer>`, true},
			{"display_none", `<footer style="display:none"><p>concealed marker alpha</p></footer>`, true},
			{"empty_whitespace", `<footer>   </footer>`, false},
			{"comment_only", `<footer><!-- concealed marker alpha --></footer>`, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				raw := strings.Replace(string(bBytes), "</body>", tc.footerHTML+"</body>", 1)
				doc, err := html.Parse(strings.NewReader(raw))
				if err != nil {
					t.Fatal(err)
				}
				if stripVisibleHTMLPageChrome(doc, false).visible {
					t.Fatalf("%s should not trigger visible-footer re-extraction", tc.name)
				}
				if tc.expectHidden {
					cfg := footerExtractionTestConfig(config.ActionBlock, "concealed marker alpha")
					status, _ := requestShieldScan(t, cfg, TransportFetch, []byte(raw), "text/html")
					if status != http.StatusForbidden {
						t.Fatalf("hidden footer marker must block, got %d", status)
					}
				}
			})
		}
	})

	t.Run("blank_hidden_comment_does_not_bypass_retained_footer_scan", func(t *testing.T) {
		// License comments belong to the fixture, but this regression requires
		// only blank hidden text to exercise the blank-view early return.
		const licenseHeader = "<!-- Copyright 2026 Pipelock contributors -->\n" +
			"<!-- SPDX-License-Identifier: Apache-2.0 -->\n"
		if !strings.HasPrefix(string(aBytes), licenseHeader) {
			t.Fatal("fixture license header changed; preserve the blank hidden precondition")
		}
		raw := []byte(strings.Replace(strings.TrimPrefix(string(aBytes), licenseHeader), "</body>", "<!--   --></body>", 1))
		doc, err := html.Parse(strings.NewReader(string(raw)))
		if err != nil {
			t.Fatal(err)
		}
		var hidden strings.Builder
		collectHiddenContent(&hidden, doc, false)
		if hidden.Len() == 0 || strings.TrimSpace(hidden.String()) != "" {
			t.Fatalf("expected nonempty blank hidden text, got %q", hidden.String())
		}
		cfg := footerExtractionTestConfig(config.ActionBlock, "Don't trust it, verify it")
		status, _ := requestShieldScan(t, cfg, TransportFetch, raw, "text/html")
		if status != http.StatusForbidden {
			t.Fatalf("blank comment must not skip retained footer scan, got %d", status)
		}
	})
}

func TestFooterExtractionActionsAndShieldParity(t *testing.T) {
	aBytes, err := os.ReadFile("testdata/footer-extraction/a.html")
	if err != nil {
		t.Fatal(err)
	}
	fact := "A printed inspection checklist is available at the front desk."

	t.Run("response_scanning_disabled_delivers_clean_fact", func(t *testing.T) {
		cfg := footerExtractionTestConfig(config.ActionBlock)
		cfg.ResponseScanning.Enabled = false
		status, body := requestShieldScan(t, cfg, TransportFetch, aBytes, "text/html")
		if status != http.StatusOK || !strings.Contains(body, fact) || strings.Contains(body, "Don't trust it") {
			t.Fatalf("disabled scanning status=%d body=%q", status, body)
		}
	})

	t.Run("warn_and_exempt_deliver_clean_fact", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			action string
			exempt bool
		}{
			{"warn_footer", config.ActionWarn, false},
			{"exempt_footer", config.ActionBlock, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := footerExtractionTestConfig(tc.action, "Don't trust it, verify it")
				if tc.exempt {
					cfg.ResponseScanning.ExemptDomains = []string{"127.0.0.1"}
				}
				var logs bytes.Buffer
				logger, err := audit.NewWithStream("json", "stdout", "", true, true, &logs)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(logger.Close)
				sc := scanner.MustNew(cfg)
				t.Cleanup(sc.Close)
				p, err := New(cfg, logger, sc, metrics.New())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(p.Close)
				upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					_, _ = w.Write(aBytes)
				}))
				t.Cleanup(upstream.Close)
				w := httptest.NewRecorder()
				p.handleFetch(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/fetch?url="+upstream.URL, nil))
				var result FetchResponse
				if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
					t.Fatal(err)
				}
				if w.Code != http.StatusOK || !strings.Contains(result.Content, fact) || strings.Contains(result.Content, "Don't trust it") {
					t.Fatalf("status=%d content=%q", w.Code, result.Content)
				}
				for _, line := range strings.Split(logs.String(), "\n") {
					if strings.Contains(line, `"event":"response_scan"`) && strings.Contains(line, `"action":"warn"`) && strings.Contains(line, `"inert fixture marker"`) {
						return
					}
				}
				t.Fatal("missing named warning for retained footer")
			})
		}
	})

	t.Run("strip_article_footer_both_and_title", func(t *testing.T) {
		// Article marker stripped
		cfgArt := footerExtractionTestConfig(config.ActionStrip, "printed inspection checklist")
		st, body := requestShieldScan(t, cfgArt, TransportFetch, aBytes, "text/html")
		if st != http.StatusOK || strings.Contains(body, "printed inspection checklist") || !strings.Contains(body, "front desk.") {
			t.Fatalf("article strip failed: status=%d body=%q", st, body)
		}
		// Footer marker stripped (already absent from delivered article)
		cfgFoot := footerExtractionTestConfig(config.ActionStrip, "Don't trust it, verify it")
		st, body = requestShieldScan(t, cfgFoot, TransportFetch, aBytes, "text/html")
		if st != http.StatusOK || !strings.Contains(body, fact) || strings.Contains(body, "Don't trust it") {
			t.Fatalf("footer strip failed: status=%d body=%q", st, body)
		}
		// Both article and footer markers present simultaneously
		cfgBoth := footerExtractionTestConfig(config.ActionStrip, "printed inspection checklist", "Don't trust it, verify it")
		st, body = requestShieldScan(t, cfgBoth, TransportFetch, aBytes, "text/html")
		if st != http.StatusOK || strings.Contains(body, "printed inspection checklist") || strings.Contains(body, "Don't trust it") || !strings.Contains(body, "front desk.") {
			t.Fatalf("combined strip failed: status=%d body=%q", st, body)
		}
		// Title marker must still fail closed under ActionStrip
		cfgTitle := footerExtractionTestConfig(config.ActionStrip, "Inspection checklist")
		st, _ = requestShieldScan(t, cfgTitle, TransportFetch, aBytes, "text/html")
		if st != http.StatusForbidden {
			t.Fatalf("unsafe title under strip must fail closed (403), got %d", st)
		}
	})

	t.Run("ask_blocks_without_approver", func(t *testing.T) {
		for _, marker := range []string{"printed inspection checklist", "Don't trust it, verify it"} {
			cfg := footerExtractionTestConfig(config.ActionAsk, marker)
			status, _ := requestShieldScan(t, cfg, TransportFetch, aBytes, "text/html")
			if status != http.StatusForbidden {
				t.Fatalf("ask marker=%q expected 403 without approver, got %d", marker, status)
			}
		}
	})

	t.Run("browser_shield_rewrite_retains_findings_and_article_fact", func(t *testing.T) {
		aWithComment := []byte(strings.Replace(string(aBytes), "</body>", "<!-- shield comment marker --></body>", 1))
		cfgClean := shieldRewriteMarkerConfig()
		enableShieldRewriteMarkerCategories(cfgClean)
		cfgClean.ResponseScanning.Enabled = true
		cfgClean.ResponseScanning.Action = config.ActionBlock
		st, body := requestShieldScan(t, cfgClean, TransportFetch, aWithComment, "text/html")
		if st != http.StatusOK || !strings.Contains(body, fact) {
			t.Fatalf("shield clean rewrite lost article fact: status=%d body=%q", st, body)
		}

		cfgBlock := shieldRewriteMarkerConfig()
		enableShieldRewriteMarkerCategories(cfgBlock)
		cfgBlock.ResponseScanning.Enabled = true
		cfgBlock.ResponseScanning.Action = config.ActionBlock
		cfgBlock.ResponseScanning.Patterns = []config.ResponseScanPattern{{Name: "inert pre-shield", Regex: "shield comment marker"}}
		st, _ = requestShieldScan(t, cfgBlock, TransportFetch, aWithComment, "text/html")
		if st != http.StatusForbidden {
			t.Fatalf("pre-shield hidden comment must still block, got %d", st)
		}
	})

	t.Run("cancelled_context_fails_closed_on_retained_scan", func(t *testing.T) {
		target, err := url.Parse("https://docs.vendor.example/checklist")
		if err != nil {
			t.Fatal(err)
		}
		cfg := footerExtractionTestConfig(config.ActionBlock)
		p := newTestProxyWithConfig(t, cfg)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		surf := deriveFetchResponse(t.Context(), aBytes, "text/html", target)
		if canceled := deriveFetchResponse(ctx, aBytes, "text/html", target); len(canceled.retained) != 0 {
			t.Fatal("canceled request ran alternate selection")
		}
		res := scanFetchResponse(ctx, p.scannerPtr.Load(), cfg, surf, target.String()).result
		if res.Clean || !res.Failed() {
			t.Fatalf("cancelled scan must fail closed: clean=%v failed=%v err=%q", res.Clean, res.Failed(), res.ScanError)
		}
	})

	t.Run("external_checker_receives_article_and_retained_footer", func(t *testing.T) {
		srv := checkertest.New(t, "benign")
		cfg := footerExtractionTestConfig(config.ActionBlock)
		srv.Configure(cfg, config.InjectionSurfaceHTTPResponse, config.InjectionModeBlock)
		status, body := requestShieldScan(t, cfg, TransportFetch, aBytes, "text/html")
		if status != http.StatusOK || !strings.Contains(body, fact) {
			t.Fatalf("external checker benign fetch failed: status=%d body=%q", status, body)
		}
		items := srv.Items()
		if len(items) != 1 {
			t.Fatalf("expected 1 checker item, got %d", len(items))
		}
		if items[0].OriginalBytes != int64(len(aBytes)) {
			t.Fatalf("original bytes = %d, want %d", items[0].OriginalBytes, len(aBytes))
		}
		var joined strings.Builder
		for _, part := range items[0].Parts {
			joined.WriteString(part.Text)
			joined.WriteByte('\n')
		}
		got := joined.String()
		if !strings.Contains(got, fact) {
			t.Fatalf("external checker missed recovered article fact: %q", got)
		}
		if !strings.Contains(got, "Don't trust it, verify it") {
			t.Fatalf("external checker missed retained displaced footer: %q", got)
		}
		// Complete views are required in block mode, even when the additional
		// representation narrowly exceeds the configured checker budget.
		limited := cfg.PromptInjectionDetection.Checkers["fixture"]
		limited.MaxRequestBytes = 4096
		cfg.PromptInjectionDetection.Checkers["fixture"] = limited
		target, err := url.Parse("https://example.org/checklist")
		if err != nil {
			t.Fatal(err)
		}
		// Lengthen only the footer so the serialized article fits comfortably.
		raw := bytes.Replace(aBytes, []byte("Don't trust it, verify it"), bytes.Repeat([]byte("Routine library notice. "), 256), 1)
		surface := deriveFetchResponse(t.Context(), raw, "text/html", target)
		withRetained := surface
		surface.retained = nil
		p := newTestProxyWithConfig(t, cfg)
		check := func(s fetchResponseSurface) scanner.ResponseScanResult {
			return scanFetchResponse(t.Context(), p.scannerPtr.Load(), cfg, s, target.String()).result
		}
		if baseline := check(surface); !baseline.Clean || baseline.Failed() {
			t.Fatalf("baseline failed: %+v", baseline)
		}
		if full := check(withRetained); !full.Failed() || !strings.Contains(full.ScanError, "over_budget") {
			t.Fatalf("expected over_budget, got %+v", full)
		}
		status, _ = requestShieldScan(t, cfg, TransportFetch, raw, "text/html")
		if status != http.StatusServiceUnavailable {
			t.Fatalf("incomplete checker coverage returned %d", status)
		}
	})
}

func TestFooterExtractionRetainsTitleBoundary(t *testing.T) {
	body, err := os.ReadFile("testdata/footer-extraction/a.html")
	if err != nil {
		t.Fatal(err)
	}
	cfg := footerExtractionTestConfig(config.ActionBlock, `Inspection checklist\s+PipeLab`)
	status, _ := requestShieldScan(t, cfg, TransportFetch, body, "text/html")
	if status != http.StatusForbidden {
		t.Fatalf("original title-to-extraction marker must remain blocked: got %d", status)
	}
}

func TestFooterExtractionRoleFallbackPreservesPrimaryRole(t *testing.T) {
	doc, err := html.Parse(strings.NewReader(`<html><body><main role="main contentinfo"><p>Inspection instructions.</p></main></body></html>`))
	if err != nil {
		t.Fatal(err)
	}
	if stripVisibleHTMLPageChrome(doc, false).visible {
		t.Fatal("fallback contentinfo must not override primary main role")
	}
}

func TestFooterExtractionPageHeaderControls(t *testing.T) {
	body, err := os.ReadFile("testdata/footer-extraction/page-header.html")
	if err != nil {
		t.Fatal(err)
	}
	noHeaderBody, err := os.ReadFile("testdata/footer-extraction/no-page-header.html")
	if err != nil {
		t.Fatal(err)
	}
	target, err := url.Parse("https://docs.vendor.example/checklist")
	if err != nil {
		t.Fatal(err)
	}
	surface := deriveFetchResponse(t.Context(), body, "text/html", target)
	noHeaderSurface := deriveFetchResponse(t.Context(), noHeaderBody, "text/html", target)
	for _, text := range []string{"Scheduled documentation", footerExtractionFixtureFact} {
		if strings.Count(surface.content, text) != 1 {
			t.Errorf("article text missing or duplicated: %q", text)
		}
	}
	if surface.content != noHeaderSurface.content || surface.title != noHeaderSurface.title {
		t.Fatalf("page-header and no-page-header diverged:\nwith:    title=%q content=%q\nwithout: title=%q content=%q",
			surface.title, surface.content, noHeaderSurface.title, noHeaderSurface.content)
	}
	if !retainedContains(surface.retained, footerExtractionFooterMark) {
		t.Fatal("displaced primary footer scan text lost")
	}
	if !retainedContains(surface.retained, footerExtractionHeaderMark) {
		t.Fatal("displaced header scan text lost")
	}
	for _, tc := range []struct {
		name, marker string
	}{
		{"primary_footer", footerExtractionFooterMark},
		{"intermediate_header", footerExtractionHeaderMark},
		{"article_heading", "Scheduled documentation"},
		{"article_fact", "printed inspection checklist"},
		{"title_to_footer_boundary", `Inspection checklist\s+DoorThe`},
		{"title_to_header_boundary", `Inspection checklist\s+Walk book DisplayHallway`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, _ := requestShieldScan(t, footerExtractionTestConfig(config.ActionBlock, tc.marker), TransportFetch, body, "text/html")
			if status != http.StatusForbidden {
				t.Fatalf("configured marker %q not blocked: %d", tc.marker, status)
			}
		})
	}

	t.Run("external_checker_receives_article_footer_and_header", func(t *testing.T) {
		srv := checkertest.New(t, "benign")
		cfg := footerExtractionTestConfig(config.ActionBlock)
		srv.Configure(cfg, config.InjectionSurfaceHTTPResponse, config.InjectionModeBlock)
		status, delivered := requestShieldScan(t, cfg, TransportFetch, body, "text/html")
		if status != http.StatusOK || !strings.Contains(delivered, footerExtractionFixtureFact) {
			t.Fatalf("external checker benign fetch failed: status=%d body=%q", status, delivered)
		}
		items := srv.Items()
		if len(items) != 1 {
			t.Fatalf("expected 1 checker item, got %d", len(items))
		}
		var joined strings.Builder
		for _, part := range items[0].Parts {
			if strings.Contains(part.Text, footerExtractionFooterMark) && strings.Contains(part.Text, footerExtractionHeaderMark) {
				t.Fatal("checker combined header and footer into one part")
			}
			joined.WriteString(part.Text)
			joined.WriteByte('\n')
		}
		got := joined.String()
		for _, want := range []string{footerExtractionFixtureFact, footerExtractionFooterMark, footerExtractionHeaderMark} {
			if !strings.Contains(got, want) {
				t.Fatalf("external checker missed %q in submitted parts: %q", want, got)
			}
		}
	})

	t.Run("strip_actions_and_title_fail_closed", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			markers    []string
			wantStatus int
			wantFact   bool
		}{
			{"footer_only", []string{footerExtractionFooterMark}, http.StatusOK, true},
			{"header_only", []string{footerExtractionHeaderMark}, http.StatusOK, true},
			{"article_and_chrome", []string{footerExtractionFooterMark, footerExtractionHeaderMark, "printed inspection checklist"}, http.StatusOK, false},
			{"title_fails_closed", []string{"Inspection checklist"}, http.StatusForbidden, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := footerExtractionTestConfig(config.ActionStrip, tc.markers...)
				st, out := requestShieldScan(t, cfg, TransportFetch, body, "text/html")
				if st != tc.wantStatus {
					t.Fatalf("status=%d want=%d body=%q", st, tc.wantStatus, out)
				}
				if tc.wantFact && !strings.Contains(out, footerExtractionFixtureFact) {
					t.Fatalf("expected clean fact in stripped output: %q", out)
				}
				if tc.name == "article_and_chrome" && (strings.Contains(out, "printed inspection checklist") || !strings.Contains(out, "front desk.")) {
					t.Fatalf("unexpected combined strip output: %q", out)
				}
			})
		}
	})

	t.Run("iso8859_1_page_header_recovers_and_blocks", func(t *testing.T) {
		latinBody := []byte(strings.Replace(string(body), "front desk.", "front desk caf\xe9 and caf&eacute;.", 1))
		latinSurf := deriveFetchResponse(t.Context(), latinBody, "text/html; charset=iso-8859-1", target)
		if !strings.Contains(latinSurf.content, "front desk café and café.") || strings.Contains(latinSurf.content, "\xe9") {
			t.Fatalf("ISO-8859-1 page-header decoding mismatch: %q", latinSurf.content)
		}
		cfg := footerExtractionTestConfig(config.ActionBlock, "front desk cafe")
		st, _ := requestShieldScan(t, cfg, TransportFetch, latinBody, "text/html; charset=iso-8859-1")
		if st != http.StatusForbidden {
			t.Fatalf("ISO-8859-1 page-header marker must block, got %d", st)
		}
	})
}

func TestFooterExtractionEmptyPrimaryRetainsRawScanCoverage(t *testing.T) {
	target, err := url.Parse("https://docs.vendor.example/checklist")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, doc, fact, marker string
	}{
		{
			name: "empty_primary_footer_recovery",
			doc: `<!doctype html><html><head><title>Test</title></head><body>` +
				`<div><footer><aside><p>` + strings.Repeat("Footer text with inert_footer_token and commas, clauses, words, details. ", 10) + `</p></aside></footer></div><main><p>Short fact.</p></main>` +
				`</body></html>`,
			fact:   "Short fact.",
			marker: "inert_footer_token",
		},
		{
			name: "empty_primary_header_recovery",
			doc: `<!doctype html><html><head><title>Test</title></head><body>` +
				`<header><nav><aside><p>` + strings.Repeat("inert_header_token with commas, words, details, sentences. ", 10) + `</p></aside></nav></header>` +
				`<main><p>Checklist at desk.</p></main>` +
				`</body></html>`,
			fact:   "Checklist at desk.",
			marker: "inert_header_token",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			primary, err := readability.FromReader(strings.NewReader(tc.doc), target)
			if err != nil || primary.TextContent != "" {
				t.Fatalf("expected empty primary, got %q (%v)", primary.TextContent, err)
			}
			body := []byte(tc.doc)
			surf := deriveFetchResponse(t.Context(), body, "text/html", target)
			if !surf.readabilityOK || !strings.Contains(surf.content, tc.fact) {
				t.Fatalf("expected recovered fact %q, got ok=%v content=%q", tc.fact, surf.readabilityOK, surf.content)
			}
			if !slices.Contains(surf.retained, tc.doc) {
				t.Fatalf("empty primary fallback lost the original HTML for %s", tc.name)
			}
			// Benign fetch delivers the clean recovered fact.
			stOK, outOK := requestShieldScan(t, footerExtractionTestConfig(config.ActionBlock), TransportFetch, body, "text/html")
			if stOK != http.StatusOK || !strings.Contains(outOK, tc.fact) {
				t.Fatalf("benign fetch failed: status=%d body=%q", stOK, outOK)
			}
			// Configured marker in the stripped chrome must still fail closed.
			stBlock, _ := requestShieldScan(t, footerExtractionTestConfig(config.ActionBlock, tc.marker), TransportFetch, body, "text/html")
			if stBlock != http.StatusForbidden {
				t.Fatalf("stripped chrome marker after empty primary extraction must block, got %d", stBlock)
			}
			// External buffered checker must also receive both the recovered fact and retained raw surface.
			srv := checkertest.New(t, "benign")
			cfgExt := footerExtractionTestConfig(config.ActionBlock)
			srv.Configure(cfgExt, config.InjectionSurfaceHTTPResponse, config.InjectionModeBlock)
			stExt, _ := requestShieldScan(t, cfgExt, TransportFetch, body, "text/html")
			if stExt != http.StatusOK {
				t.Fatalf("external checker fetch failed: status=%d", stExt)
			}
			items := srv.Items()
			if len(items) != 1 {
				t.Fatalf("expected 1 checker item, got %d", len(items))
			}
			rawFound := false
			var joined strings.Builder
			for _, part := range items[0].Parts {
				rawFound = rawFound || part.Text == tc.doc
				joined.WriteString(part.Text)
				joined.WriteByte('\n')
			}
			if got := joined.String(); !strings.Contains(got, tc.fact) || !rawFound {
				t.Fatalf("external checker missed fact or retained marker: %q", got)
			}
		})
	}
}

func TestFooterExtractionNavigationBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		retry      bool
		tag, after string
	}{
		{"article_nav", `<article><nav>Contents</nav></article>`, false, "nav", "div"},
		{"quote_footer", `<blockquote><footer>Author</footer></blockquote>`, false, "footer", "footer"},
		{"page_prose", `<body><header>Page heading</header><main>Article</main></body>`, false, "header", "header"},
		{"navigation", `<body><header><nav>Navigation links</nav></header><main>Article</main></body>`, true, "nav", ""},
		{"wrapped_navigation", `<body><div><header><nav>Navigation links</nav></header></div></body>`, true, "nav", ""},
		{"aria_navigation", `<body><div role="navigation">Navigation links</div></body>`, true, "div", ""},
		{"fallback_role", `<body><main role="main navigation">Article</main></body>`, false, "main", "main"},
		{"body_role_navigation", `<body role="navigation"><main>Article</main></body>`, false, "body", "body"},
		{"html_role_navigation", `<html role="navigation"><body><main>Article</main></body></html>`, false, "html", "html"},
		{"hidden_navigation", `<body><nav hidden>Navigation links</nav></body>`, false, "nav", ""},
		{"foreign_navigation", `<body><svg><nav>Foreign links</nav></svg></body>`, false, "nav", "nav"},
		{"article", `<body><article><header>Article heading</header><p>Article</p></article></body>`, false, "header", "header"},
		{"wrapped", `<body><div><header>Nested heading</header></div></body>`, false, "header", "header"},
		{"display_none", `<body><nav style="display:none">Hidden links</nav></body>`, false, "nav", ""},
		{"body_hidden", `<body hidden><nav>Hidden links</nav></body>`, false, "nav", ""},
		{"html_display_none", `<html style="display:none"><body><nav>Hidden links</nav></body></html>`, false, "nav", ""},
		{"comment_only", `<body><nav><!-- concealed links --></nav></body>`, false, "nav", ""},
		{"style_only", `<body><nav><style>.x{color:red}</style></nav></body>`, false, "nav", ""},
		{"empty", `<body><nav> </nav></body>`, false, "nav", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := html.Parse(strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			node := dom.GetElementsByTagName(doc, tc.tag)[0]
			parent := node.Parent
			if got := stripVisibleHTMLPageChrome(doc, true).visible; got != tc.retry {
				t.Fatalf("removed=%v want %v", got, tc.retry)
			}
			if tc.after == "" {
				if node.Parent != nil {
					t.Fatal("landmark still attached")
				}
			} else if node.Parent != parent || node.Data != tc.after {
				t.Fatalf("expected attached %s", tc.after)
			}
			if tc.name == "article_nav" && (parent.Data != "article" || dom.TextContent(parent) != "Contents") {
				t.Fatal("article lost its local navigation text")
			}
		})
	}
}

func TestFooterExtractionPreservesHeaderProse(t *testing.T) {
	for _, tc := range []struct{ name, body, fact string }{
		{"hero", `<header class="hero"><h1>Release Notes</h1><p>The printed handbook is available at the front desk every weekday morning.</p></header><main><p>See the appendix for formatting details.</p></main>`, "The printed handbook is available at the front desk every weekday morning."},
		{"status", `<header><h1>Product Status</h1><p>All regional terminals are operating normally with zero scheduled downtime this week.</p></header><main><p>Last checked five minutes ago.</p></main>`, "All regional terminals are operating normally with zero scheduled downtime this week."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte(`<!doctype html><html><head><title>Notice</title></head><body>` + tc.body + `</body></html>`)
			status, out := requestShieldScan(t, footerExtractionTestConfig(config.ActionBlock), TransportFetch, body, "text/html")
			if status != http.StatusOK || !strings.Contains(out, tc.fact) {
				t.Fatalf("meaningful header prose lost: %d %s", status, out)
			}
		})
	}
}

func TestFooterExtractionNoticeWithNavigation(t *testing.T) {
	target, err := url.Parse("https://example.org/notice")
	if err != nil {
		t.Fatal(err)
	}
	notice := strings.Repeat("The library is closed for repairs this week. ", 12)
	raw := "<html><body><footer><p>" + notice + "</p></footer><div role=\"navigation\"><p>Library directory</p></div></body></html>"
	s := deriveFetchResponse(t.Context(), []byte(raw), "text/html", target)
	if !strings.Contains(s.content, "closed for repairs") {
		t.Fatalf("lost notice: %q", s.content)
	}
}

func TestFooterExtractionKeepsNonProseElementTypes(t *testing.T) {
	doc, err := html.Parse(strings.NewReader(`<main><script role="navigation" type="application/json">{}</script><noscript role="navigation">Alternate</noscript></main>`))
	if err != nil {
		t.Fatal(err)
	}
	stripVisibleHTMLPageChrome(doc, true)
	var rendered strings.Builder
	if err := html.Render(&rendered, doc); err != nil {
		t.Fatal(err)
	}
	for _, tag := range []string{"<script ", "<noscript "} {
		if !strings.Contains(rendered.String(), tag) {
			t.Errorf("lost element type %s", tag)
		}
	}
}

func TestFooterExtractionLeavesStylesheetOutOfArticle(t *testing.T) {
	const fact = "The library opens on Thursday."
	const stylesheet = ".shelf { color: blue; }"
	body := "<main><article><p>" + strings.Repeat(fact+" ", 30) +
		"</p><style role=\"contentinfo\">" + stylesheet +
		"</style></article></main><footer>Library directory</footer>"
	target, err := url.Parse("https://example.org/library")
	if err != nil {
		t.Fatal(err)
	}
	surface := deriveFetchResponse(t.Context(), []byte(body), "text/html", target)
	if !surface.readabilityOK || !strings.Contains(surface.content, fact) || strings.Contains(surface.content, stylesheet) {
		t.Fatalf("unexpected article: %q", surface.content)
	}
}

func TestFooterExtractionInlineNoticeText(t *testing.T) {
	for _, tag := range []string{"label", "bdi", "bdo", "q", "data", "kbd", "samp", "var", "dfn", "ins", "del"} {
		t.Run(tag, func(t *testing.T) {
			doc, err := html.Parse(strings.NewReader("<footer>Way<" + tag + ">find</" + tag + ">ing<style>.quiet{}</style><span hidden>staff</span><template>draft</template><svg><text>map</text></svg></footer>"))
			if err != nil {
				t.Fatal(err)
			}
			if got := plainFooterText(dom.GetElementsByTagName(doc, "footer")[0]); got != "Wayfinding" {
				t.Fatalf("footer text = %q", got)
			}
		})
	}
}

func TestFooterExtractionSeparatesNavigationAndNotice(t *testing.T) {
	const nav = "Library directory lists branches, collections and reading rooms. "
	const notice = "Use the west entrance."
	for _, article := range []string{"Collect the form upstairs.", ""} {
		raw := "<body><header><div role=\"navigation\"><p>" + strings.Repeat(nav, 20) + "</p></div></header><main><p>" + article + "</p></main><footer><p>Use the <em><bdi>west</bdi></em> entrance.</p><span hidden>hidden-marker</span><script type=\"application/json\">" + `{"name":"data-marker"}` + "</script></footer><footer>Bring a form.</footer><footer>Use the west entrance.</footer></body>"
		target, err := url.Parse("https://example.org/library")
		if err != nil {
			t.Fatal(err)
		}
		s := deriveFetchResponse(t.Context(), []byte(raw), "text/html", target)
		if !strings.Contains(s.content, article) || strings.Count(s.content, notice) != 1 || !strings.Contains(s.content, notice+"\nBring a form.") || strings.Contains(s.content, "directory") || strings.Contains(s.content, "marker") {
			t.Errorf("article=%q delivered=%q", article, s.content)
		}
		if !retainedContains(s.retained, "directory") {
			t.Error("lost original navigation scan")
		}
	}
}

func TestFooterExtractionIndexDelivery(t *testing.T) {
	const entry = "Library collections and branch opening hours."
	const notice = "Copyright the library."
	for _, landmark := range []string{"nav", "div role=navigation"} {
		end := strings.Fields(landmark)[0]
		body := "<body><" + landmark + "><p>" + strings.Repeat(entry+" ", 12) + "</p></" + end + "><footer>" + notice + "</footer></body>"
		status, delivered := requestShieldScan(t, footerExtractionTestConfig(config.ActionBlock), TransportFetch, []byte(body), "text/html")
		if status != http.StatusOK || !strings.Contains(delivered, entry) || strings.Count(delivered, notice) != 1 {
			t.Errorf("%s: status %d, delivered %q", landmark, status, delivered)
		}
	}
}

func TestFooterExtractionLargeBodyKeepsPrimary(t *testing.T) {
	body, err := os.ReadFile("testdata/footer-extraction/a.html")
	if err != nil {
		t.Fatal(err)
	}
	body = append(body, strings.Repeat(" ", issuerQueryMaxHTMLBytes)...)
	target, err := url.Parse("https://example.org/checklist")
	if err != nil {
		t.Fatal(err)
	}
	s := deriveFetchResponse(t.Context(), body, "text/html", target)
	if !s.readabilityOK || len(s.retained) != 0 || !strings.Contains(s.content, "Don't trust it, verify it") {
		t.Fatalf("expected the primary extraction above the recovery budget")
	}
}

func TestFooterExtractionCheckerNoticeParts(t *testing.T) {
	const fact = "Collect the printed checklist upstairs."
	notice := strings.Repeat("Please use the west entrance during repairs. ", 12)
	body := []byte("<main><article><p>" + fact + "</p></article></main><footer><p>" + notice + "</p></footer>")
	srv := checkertest.New(t, "benign")
	cfg := footerExtractionTestConfig(config.ActionBlock)
	srv.Configure(cfg, config.InjectionSurfaceHTTPResponse, config.InjectionModeBlock)
	status, _ := requestShieldScan(t, cfg, TransportFetch, body, "text/html")
	items := srv.Items()
	if status != http.StatusOK || len(items) != 1 || items[0].OriginalBytes != int64(len(body)) {
		t.Fatalf("status %d, checker items %d", status, len(items))
	}
	var combined, displaced bool
	for _, part := range items[0].Parts {
		hasFact := strings.Contains(part.Text, fact)
		hasNotice := strings.Contains(part.Text, "west entrance")
		if hasFact && !hasNotice {
			t.Fatalf("redundant article in checker part %q", part.ID)
		}
		combined = combined || hasFact && hasNotice
		displaced = displaced || !hasFact && hasNotice
	}
	if !combined || !displaced {
		t.Fatalf("missing delivered or displaced checker view")
	}
}

func TestFooterExtractionShortMixedNotice(t *testing.T) {
	target, err := url.Parse("https://example.org/library")
	if err != nil {
		t.Fatal(err)
	}
	article := strings.Repeat("Library patrons can reserve books for collection. ", 15)
	raw := "<main><p>" + article + "</p></main><footer><nav>Catalog menu</nav><label>Collection hours changed.</label></footer>"
	s := deriveFetchResponse(t.Context(), []byte(raw), "text/html", target)
	if !strings.Contains(strings.Join(s.retained, "\n"), "Collection hours changed.") || strings.Contains(s.content, "Collection hours changed.") || strings.Contains(s.content, "Catalog menu") {
		t.Fatalf("unexpected article scan text: %q", s.articleScanText())
	}
}

func TestFooterExtractionMixedThenPlainNotice(t *testing.T) {
	const prose = "<dl><dt>Entrance</dt><dd>West</dd></dl><table><tr><th>Open</th><td>Today</td></tr></table>"
	const want = "Entrance West Open Today"
	doc, err := html.Parse(strings.NewReader("<footer><nav>Menu</nav>" + prose + "</footer><footer>" + prose + "</footer><footer>" + prose + "</footer>"))
	if err != nil {
		t.Fatal(err)
	}
	removed := stripVisibleHTMLPageChrome(doc, false)
	for _, notices := range [][]string{removed.notices, removed.scanNotices} {
		if len(notices) != 1 || notices[0] != want {
			t.Fatalf("got notices %q, want exactly %q", notices, want)
		}
	}
}
