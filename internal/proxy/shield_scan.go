// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"

	"github.com/go-shiori/dom"
	readability "github.com/go-shiori/go-readability"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"

	"github.com/luckyPipewrench/pipelock/internal/checker"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/shield"
)

// fetchResponseSurface is the fetch representation shared by retention and
// delivery. Successful readability extraction excludes executable scripts and
// markup; only the existing extraction-failure fallback scans raw HTML.
// retained carries any displaced primary or intermediate readability text (or
// raw HTML when primary extraction was empty) that must stay on the
// classification-only scan surface without being delivered.
type fetchResponseSurface struct {
	content, title, hidden string
	originalBytes          int64
	contentType            string // header value; only its category reaches a checker
	html, readabilityOK    bool
	extractionErr          error
	retained               []string
}

func (s fetchResponseSurface) articleScanText() string {
	if s.title == "" {
		return s.content
	}
	return s.title + "\n" + s.content
}

func deriveFetchResponse(ctx context.Context, body []byte, contentType string, target *url.URL) fetchResponseSurface {
	surface := fetchResponseSurface{content: string(body), contentType: contentType, originalBytes: int64(len(body))}
	mediaType, valid := shieldMediaTypeEssence(contentType)
	surface.html = valid && (mediaType == "text/html" || mediaType == "application/xhtml+xml") && !scanner.IsVerifiedImageResponseBody(body)
	if !surface.html {
		return surface
	}
	decoded, utf16, err := decodeShieldUTF16(body, contentType, shield.PipelineHTML)
	if err != nil {
		surface.html = false // Preserve the existing body-scanner fallback.
		return surface
	}
	if utf16 {
		surface.content = decoded
	}
	original := surface.content
	if ctx.Err() != nil {
		return surface
	}
	root, parseErr := html.Parse(strings.NewReader(original))
	if parseErr != nil {
		surface.hidden = original
	} else {
		var hidden strings.Builder
		collectHiddenContent(&hidden, root, false)
		surface.hidden = hidden.String()
	}
	// Readability decodes and normalizes its input before parsing. Reuse that
	// document for every pass; retain the original hidden scan above.
	if ctx.Err() != nil {
		return surface
	}
	doc, err := dom.Parse(strings.NewReader(original))
	if err != nil {
		surface.extractionErr = err
		return surface
	}
	if ctx.Err() != nil {
		return surface
	}
	article, err := readability.FromDocument(doc, target)
	surface.extractionErr = err
	if err == nil && article.TextContent != "" {
		surface.content, surface.title = article.TextContent, article.Title
		surface.readabilityOK = true
	}
	// Apply the existing optional HTML processing budget to alternate extraction.
	if parseErr != nil || err != nil || len(original) > issuerQueryMaxHTMLBytes || len(body) > issuerQueryMaxHTMLBytes {
		return surface
	}
	primaryContent, primaryTitle := surface.content, surface.title
	var notices, scanNotices []string
	supplement := false
	for _, navigation := range []bool{false, true} {
		if ctx.Err() != nil {
			break
		}
		removed := stripVisibleHTMLPageChrome(doc, navigation)
		if !navigation {
			notices = removed.notices
			scanNotices = removed.scanNotices
		}
		if !removed.visible || ctx.Err() != nil {
			continue
		}
		alt, retryErr := readability.FromDocument(doc, target)
		if retryErr != nil {
			break
		}
		if alt.TextContent == "" {
			if !navigation || len(notices) == 0 {
				continue
			}
			supplement = true
			// An empty retry is also possible on a useful navigation index.
			// Drop only an exact page-header menu with a separate main region.
			if len(dom.GetElementsByTagName(doc, "main")) > 0 && slices.Contains(removed.headerNavigation, strings.Join(strings.Fields(surface.content), " ")) {
				surface.retained = append(surface.retained, surface.articleScanText())
				surface.content = strings.Join(notices, "\n")
				surface.readabilityOK = true
			}
			continue
		}
		switch {
		case !surface.readabilityOK:
			// Retain the raw HTML fallback that primary extraction would
			// have scanned so chrome recovery never drops scan coverage.
			if surface.content != "" {
				surface.retained = append(surface.retained, surface.content)
			}
			surface.content, surface.title = alt.TextContent, alt.Title
			surface.readabilityOK = true
		case !strings.Contains(surface.content, alt.TextContent):
			// Replace displaced extraction with the chrome-stripped article so
			// delivery stays clean and deduplicated, while retaining any
			// displaced text on the classification-only scan surface.
			orig := surface.articleScanText()
			surface.content = alt.TextContent
			if surface.title == "" {
				surface.title = alt.Title
			}
			// Keep the exact previous title/content scan, including matches
			// spanning its boundary or anchored to the old representation.
			surface.retained = append(surface.retained, orig)
		}
	}
	// Supplement recovered articles only with text from the removed footer
	// itself. A primary or intermediate view can be entirely navigation.
	if surface.readabilityOK && (supplement || len(surface.retained) > 0) && len(notices) > 0 {
		missing := notices[:0]
		for _, notice := range notices {
			if !strings.Contains(surface.content, notice) {
				missing = append(missing, notice)
			}
		}
		if len(missing) > 0 {
			// Preserve the original scan boundary if the primary article itself
			// changes. A newly recovered article is assembled for the first time here.
			if surface.content == primaryContent && surface.title == primaryTitle {
				surface.retained = append(surface.retained, surface.articleScanText())
			}
			surface.content += "\n" + strings.Join(missing, "\n")
		}
	}
	if len(scanNotices) == 0 {
		return surface
	}
	delivered := surface.articleScanText()
	for _, notice := range scanNotices {
		if !strings.Contains(delivered, notice) && !slices.ContainsFunc(surface.retained, func(view string) bool { return strings.Contains(view, notice) }) {
			surface.retained = append(surface.retained, notice)
		}
	}
	return surface
}

type removedPageChrome struct {
	visible          bool
	headerNavigation []string
	notices          []string
	scanNotices      []string
	seenNotices      map[string]bool // value records whether a plain footer supplied the notice
}

func stripVisibleHTMLPageChrome(n *html.Node, navigation bool) (removed removedPageChrome) {
	stripPageLandmarks(n, false, navigation, false, &removed)
	return removed
}

func stripPageLandmarks(n *html.Node, concealed, navigation, inContent bool, removed *removedPageChrome) {
	switch n.DataAtom {
	case atom.Article, atom.Main, atom.Section, atom.Blockquote, atom.Aside, atom.Figure:
		inContent = inContent || n.Namespace == ""
	}
	for child := n.FirstChild; child != nil; {
		next := child.NextSibling
		if child.Type == html.ElementNode {
			childConcealed := childConcealedState(child, concealed)
			if (!navigation && isHTMLFooterLandmark(child)) || (navigation && isHTMLNavigationLandmark(child)) {
				if inContent {
					// Neutralize native landmark tags for Readability. A role on
					// any other element must preserve its original HTML semantics.
					if child.DataAtom == atom.Footer || child.DataAtom == atom.Nav {
						child.DataAtom, child.Data = atom.Div, "div"
					}
				} else {
					if !childConcealed && nodeHasVisibleText(child) {
						removed.visible = true
						if navigation && child.Parent.DataAtom == atom.Header {
							removed.headerNavigation = append(removed.headerNavigation, strings.Join(strings.Fields(dom.TextContent(child)), " "))
						}
						if !navigation {
							if notice := plainFooterText(child); notice != "" {
								if removed.seenNotices == nil {
									removed.seenNotices = make(map[string]bool)
								}
								delivered, scanned := removed.seenNotices[notice]
								if !scanned {
									removed.scanNotices = append(removed.scanNotices, notice)
								}
								if !delivered && !hasVisibleNavigation(child) {
									removed.notices = append(removed.notices, notice)
									delivered = true
								}
								removed.seenNotices[notice] = delivered
							}
						}
					}
					n.RemoveChild(child)
					child = next
					continue
				}
			}
			stripPageLandmarks(child, childConcealed, navigation, inContent, removed)
		}
		child = next
	}
}

// Preserve prose and inline formatting boundaries without converting markup,
// non-rendered content or an enclosing navigation landmark to reader text.
func plainFooterText(footer *html.Node) string {
	for n := footer; n != nil; n = n.Parent {
		if n.Namespace != "" || n.DataAtom == atom.Template || isHTMLNavigationLandmark(n) || hiddenFooterText(n) {
			return ""
		}
	}
	var text strings.Builder
	writeFooterProse(&text, footer)
	return strings.Join(strings.Fields(text.String()), " ")
}

func hiddenFooterText(n *html.Node) bool {
	aria, _ := nodeAttr(n, "aria-hidden")
	return strings.EqualFold(strings.TrimSpace(aria), "true") || elementConcealsText(n)
}

func writeFooterProse(text *strings.Builder, n *html.Node) {
	if n.Type == html.TextNode {
		text.WriteString(n.Data)
		return
	}
	if n.Type != html.ElementNode || n.Namespace != "" || hiddenFooterText(n) || isHTMLNavigationLandmark(n) {
		return
	}
	block := false
	switch n.DataAtom {
	case atom.Footer, atom.Div, atom.P, atom.Section, atom.Article, atom.Address, atom.Br, atom.Blockquote, atom.Li, atom.Ul, atom.Ol, atom.H1, atom.H2, atom.H3, atom.H4, atom.H5, atom.H6,
		atom.Dl, atom.Dt, atom.Dd, atom.Table, atom.Caption, atom.Thead, atom.Tbody, atom.Tfoot, atom.Tr, atom.Th, atom.Td,
		atom.Main, atom.Header, atom.Aside, atom.Figure, atom.Figcaption, atom.Pre, atom.Hr, atom.Form, atom.Fieldset, atom.Legend,
		atom.Details, atom.Summary, atom.Menu:
		text.WriteByte(' ')
		block = true
	case atom.Template, atom.Head:
		return
	}
	for child := n.FirstChild; child != nil; child = child.NextSibling {
		writeFooterProse(text, child)
	}
	if block {
		text.WriteByte(' ')
	}
}

func hasVisibleNavigation(n *html.Node) bool {
	if n.Type != html.ElementNode || elementConcealsText(n) {
		return false
	}
	if isHTMLNavigationLandmark(n) {
		return nodeHasVisibleText(n)
	}
	for child := n.FirstChild; child != nil; child = child.NextSibling {
		if hasVisibleNavigation(child) {
			return true
		}
	}
	return false
}

func childConcealedState(child *html.Node, parentConcealed bool) bool {
	if isExecutableScriptNode(child) {
		return false
	}
	if !parentConcealed && elementConcealsText(child) {
		return true
	}
	return parentConcealed
}

// isHTMLNavigationLandmark uses explicit navigation semantics rather than
// removing headers, which can contain substantive introductory prose.
// https://html.spec.whatwg.org/multipage/sections.html#the-nav-element
// https://www.w3.org/TR/wai-aria-1.2/#navigation
func isHTMLNavigationLandmark(n *html.Node) bool {
	if n.Type != html.ElementNode || n.Namespace != "" {
		return false
	}
	if n.DataAtom == atom.Nav {
		return true
	}
	if n.DataAtom == atom.Html || n.DataAtom == atom.Body {
		return false
	}
	role, ok := nodeAttr(n, "role")
	return ok && strings.EqualFold(strings.TrimSpace(role), "navigation")
}

func isHTMLFooterLandmark(n *html.Node) bool {
	if n.Type != html.ElementNode || n.Namespace != "" {
		return false
	}
	if n.DataAtom == atom.Footer {
		return true
	}
	if n.DataAtom == atom.Html || n.DataAtom == atom.Body {
		return false
	}
	role, ok := nodeAttr(n, "role")
	if !ok {
		return false
	}
	// Do not reinterpret ARIA fallback-role lists: an earlier supported
	// role can take precedence over contentinfo. Only the unambiguous
	// single role is a footer landmark here.
	return strings.EqualFold(strings.TrimSpace(role), "contentinfo")
}

func nodeHasVisibleText(n *html.Node) bool {
	for child := n.FirstChild; child != nil; child = child.NextSibling {
		switch child.Type {
		case html.TextNode:
			if strings.TrimSpace(child.Data) != "" {
				return true
			}
		case html.ElementNode:
			if !isExecutableScriptNode(child) && !elementConcealsText(child) && nodeHasVisibleText(child) {
				return true
			}
		}
	}
	return false
}

type fetchResponseScan struct {
	result scanner.ResponseScanResult
	hidden *scanner.ResponseScanResult
}

func scanFetchResponse(ctx context.Context, sc *scanner.Scanner, cfg *config.Config, surface fetchResponseSurface, target string) (scanned fetchResponseScan) {
	key := config.InjectionSurfaceHTTPResponse
	if scanner.InjectionSurfaceFromContext(ctx) == config.InjectionSurfaceBrowserShield {
		key = config.InjectionSurfaceBrowserShield
	}
	ctx = checker.WithItemContext(scanner.WithInjectionSurface(ctx, key), checker.ContentTypeField(surface.contentType))
	defer func() {
		text := surface.articleScanText()
		texts := make([]string, 0, 2+len(surface.retained))
		texts = append(texts, text, surface.hidden)
		for _, prior := range surface.retained {
			if !slices.Contains(texts, prior) {
				texts = append(texts, prior)
			}
		}
		opts := scanner.BufferedInjectionScan{Surface: key, Transport: TransportFetch, Content: text, Texts: texts, OriginalBytes: surface.originalBytes}
		if !surface.html {
			opts.UseBody = true
			opts.Body = []byte(surface.content)
			opts.Texts = nil
		}
		scanned.result = sc.ComposeBufferedInjection(ctx, opts, scanned.result)
	}()
	if surface.html {
		// Fetch delivers title and content separately. Scan them together once,
		// preserving cross-field matches; only content is a supported strip target.
		prefix := ""
		if surface.title != "" {
			prefix = surface.title + "\n"
		}
		scanned.result = sc.ScanResponseWithSuppress(ctx, prefix+surface.content, target, cfg.Suppress)
		if prefix != "" && scanned.result.TransformedContent != "" {
			// A changed title cannot be delivered through content's strip output.
			// An unchanged prefix maps the scanner's remaining output exactly to the
			// separately delivered content, without inventing or reusing offsets.
			candidate, unchangedTitle := strings.CutPrefix(scanned.result.TransformedContent, prefix)
			scanned.result.TransformedContent = ""
			if unchangedTitle {
				scanned.result.TransformedContent = candidate
			}
		}
	} else {
		scanned.result = sc.ScanResponseBodyWithSuppress(ctx, []byte(surface.content), target, cfg.Suppress)
	}

	for _, prior := range surface.retained {
		if prior == "" {
			continue
		}
		retained := sc.ScanResponseWithSuppress(ctx, prior, target, cfg.Suppress)
		if !scanner.BlankViewAddsNoCoverage(prior, retained) {
			visibleSuppressed := scanned.result.SuppressedMatches
			scanned.result = retainShieldScan(&retained, scanned.result, []byte(surface.content))
			// Distinct displaced and delivered surfaces each retain suppression counts.
			scanned.result.SuppressedMatches = append(append([]scanner.ResponseMatch(nil), retained.SuppressedMatches...), visibleSuppressed...)
		}
	}

	if surface.hidden != "" {
		hidden := sc.ScanResponseWithSuppress(ctx, surface.hidden, target, cfg.Suppress)
		scanned.hidden = &hidden
		if scanner.BlankViewAddsNoCoverage(surface.hidden, hidden) {
			// Blank hidden markup with no assessment adds no wording coverage.
			// Findings from configured blank-text patterns still join below.
			return scanned
		}
		visibleSuppressed := scanned.result.SuppressedMatches
		scanned.result = retainShieldScan(&hidden, scanned.result, []byte(surface.content))
		// Distinct hidden and visible surfaces each retain suppression counts.
		scanned.result.SuppressedMatches = append(append([]scanner.ResponseMatch(nil), hidden.SuppressedMatches...), visibleSuppressed...)
	}
	return scanned
}

// scanBeforeShield retains classifications on the transport's scan surface.
// Callers invoke it lazily only when Shield actually changes the body.
func scanBeforeShield(ctx context.Context, sc *scanner.Scanner, cfg *config.Config, body []byte, headers http.Header, target, transport string) *scanner.ResponseScanResult {
	if !sc.ResponseScanningEnabled() || !cfg.BrowserShield.Enabled {
		return nil
	}
	contentType := responseContentType(headers)
	ctx = checker.WithItemContext(ctx, checker.ContentTypeField(contentType))
	if shieldLeavesBodyUnchanged(detectShieldPipelineForResponse(contentType, body, headers)) {
		return nil
	}
	if transport == TransportFetch {
		parsed, err := url.Parse(target)
		if err != nil {
			return nil
		}
		scanned := scanFetchBeforeShield(ctx, sc, cfg, body, headers, parsed)
		return &scanned.result
	}
	result := sc.ScanBufferedInjection(ctx, scanner.BufferedInjectionScan{Surface: config.InjectionSurfaceBrowserShield, Transport: transport, UseBody: true, Body: shieldScanSurface(cfg, contentType, body, headers, target), Target: target, Suppress: cfg.Suppress})
	result.TransformedContent = "" // Original bytes are classification-only.
	return &result
}

// scanFetchBeforeShield is the single fetch derivation of pre-Shield bytes. The
// fetch handler's lazy Shield callback calls it directly because it also keeps
// the hidden-fragment result for the readability-failure refusal.
func scanFetchBeforeShield(ctx context.Context, sc *scanner.Scanner, cfg *config.Config, original []byte, headers http.Header, target *url.URL) fetchResponseScan {
	contentType := responseContentType(headers)
	surface := shieldScanSurface(cfg, contentType, original, headers, target.String())
	scanned := scanFetchResponse(scanner.WithInjectionSurface(ctx, config.InjectionSurfaceBrowserShield), sc, cfg, deriveFetchResponse(ctx, surface, contentType, target), target.String())
	scanned.result.TransformedContent = "" // Original bytes are classification-only.
	return scanned
}

// shieldScanSurface returns the bytes the transport's own scan reads for this
// response. Media policy runs after Browser Shield on fetch, forward and
// CONNECT, so the pre-Shield bytes still hold image metadata and trailing bytes
// it removes before scanning, and hold metadata it leaves in place when the
// policy is off, skips metadata stripping, or exempts a challenge host. A
// refused verdict keeps the original bytes: the response is blocked before any
// scan result is consulted. SVG has no metadata to strip, so it passes as is.
func shieldScanSurface(cfg *config.Config, contentType string, body []byte, headers http.Header, target string) []byte {
	host := ""
	if parsed, err := url.Parse(target); err == nil {
		host = parsed.Hostname()
	}
	verdict := applyMediaPolicy(cfg, contentType, body, mediaPolicyOptions{svgShielded: true, headers: headers, host: host})
	if verdict.Blocked || verdict.StripResult == nil || !verdict.StripResult.Changed() {
		return body
	}
	return verdict.Body
}

// retainShieldScan combines findings, never transformations. Only the scan of
// the delivered representation may supply strip output; original offsets and
// transformed bytes do not address the rewritten body.
func retainShieldScan(original *scanner.ResponseScanResult, current scanner.ResponseScanResult, body []byte) scanner.ResponseScanResult {
	if original == nil {
		return current
	}
	if current.Clean && !current.Failed() && !original.Clean {
		current.TransformedContent = string(body)
	}
	current.Assessment = original.RecoveryAssessment().Merge(current.RecoveryAssessment())
	current.WarnedMatches = mergeJoinedInjectionMatches(append([]scanner.ResponseMatch(nil), original.WarnedMatches...), current.WarnedMatches)
	current.Clean = original.Clean && current.Clean
	current.Matches = mergeJoinedInjectionMatches(append([]scanner.ResponseMatch(nil), original.Matches...), current.Matches)
	current.SuppressedMatches = mergeJoinedInjectionMatches(append([]scanner.ResponseMatch(nil), original.SuppressedMatches...), current.SuppressedMatches)
	for _, match := range original.ObservedCoreMatches {
		if !slices.ContainsFunc(current.ObservedCoreMatches, func(other scanner.ObservedCoreMatch) bool {
			return reflect.DeepEqual(other, match)
		}) {
			current.ObservedCoreMatches = append(current.ObservedCoreMatches, match)
		}
	}
	current.StegoDetected = current.StegoDetected || original.StegoDetected
	current.StegoDensity = max(current.StegoDensity, original.StegoDensity)
	if original.Failed() {
		current.ScanError = original.ScanError
	}
	if current.Failed() {
		current.Clean = false
		current.TransformedContent = ""
	}
	return current
}

// Keep the retained classification in the existing signed pattern field. The
// rewrite admission remains separate from the terminal response policy verdict.
func shieldReceiptPattern(result *scanner.ResponseScanResult) string {
	if result == nil || len(result.Matches) == 0 {
		return browserShieldPattern
	}
	names := make([]string, 0, len(result.Matches))
	for _, match := range result.Matches {
		if !slices.Contains(names, match.PatternName) {
			names = append(names, match.PatternName)
		}
	}
	return browserShieldPattern + ": " + strings.Join(names, ", ")
}
