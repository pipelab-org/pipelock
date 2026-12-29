// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"html/template"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
)

const (
	mediaTypeHTML  = "text/html"
	mediaTypeJSON  = "application/json"
	mediaTypePlain = "text/plain"

	// blockCardCSP forbids everything but the card's own inline style. An
	// intercepted block is served under the destination's origin, so the page
	// must not be able to load, run or submit anything there.
	blockCardCSP = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'none'"
)

// withBlockCard marks w so a refusal of this request is delivered as the HTML
// block card. Only a client that asks for a page gets it: tunnels, WebSocket
// upgrades and clients that accept anything keep the text or JSON refusal.
func withBlockCard(w http.ResponseWriter, r *http.Request) http.ResponseWriter {
	if r.Method == http.MethodConnect || r.Header.Get("Upgrade") != "" || !prefersHTML(r.Header.Values("Accept")) {
		return w
	}
	return newRefusalWriter(w, refusalStyle{htmlCard: true})
}

// prefersHTML reports whether an Accept header names text/html itself and
// ranks it at least as high as JSON and plain text. A wildcard never asks for a
// page, but it does count toward the other two types.
func prefersHTML(accept []string) bool {
	// Each quality is the one from the most specific range that matched
	// (RFC 9110, section 12.5.1).
	type preference struct {
		quality     float64
		specificity int
	}
	var html, json, plain preference
	apply := func(p *preference, quality float64, specificity int) {
		if specificity > p.specificity || (specificity == p.specificity && quality > p.quality) {
			*p = preference{quality, specificity}
		}
	}
	for _, item := range strings.Split(strings.Join(accept, ","), ",") {
		mediaType, params, err := mime.ParseMediaType(item)
		if err != nil {
			continue
		}
		quality := 1.0
		if q, ok := params["q"]; ok {
			quality, err = strconv.ParseFloat(q, 64)
			if err != nil || !(quality >= 0 && quality <= 1) { // also rejects NaN
				continue
			}
		}
		switch mediaType {
		case mediaTypeHTML:
			apply(&html, quality, 3)
		case mediaTypeJSON:
			apply(&json, quality, 3)
		case mediaTypePlain:
			apply(&plain, quality, 3)
		case "application/*":
			apply(&json, quality, 2)
		case "text/*":
			apply(&plain, quality, 2)
		case "*/*":
			apply(&json, quality, 1)
			apply(&plain, quality, 1)
		}
	}
	return html.quality > 0 && html.quality >= json.quality && html.quality >= plain.quality
}

// blockCardLabel gives the coarse cause of a block. It takes the reason code
// alone: the detector's text, pattern names and policy rules must not reach a
// page the blocked agent can read. Related checks share a label, so the page
// says no more than the reason header already does.
func blockCardLabel(reason blockreason.Reason) string {
	switch reason {
	case blockreason.SchemeBlocked, blockreason.DomainNotAllowed, blockreason.DomainBlocklist,
		blockreason.ConnectPortNotAllowed, blockreason.SSRFPrivateIP, blockreason.SSRFMetadata, blockreason.SSRFDNSRebind:
		return "This address isn't allowed."
	case blockreason.DLPMatch, blockreason.PathEntropy, blockreason.QueryEntropy, blockreason.BodyEntropy,
		blockreason.SubdomainEntropy, blockreason.CrossRequestDeny:
		return "This traffic may contain sensitive data."
	case blockreason.PromptInjection, blockreason.MediaPolicy, blockreason.ToolPoisoning:
		return "This content didn't pass a safety check."
	case blockreason.URLLength, blockreason.RateLimit, blockreason.DataBudget, blockreason.ResponseSize:
		return "A traffic limit was reached."
	case blockreason.ResponseIncomplete, blockreason.RequestBodyInspectionLimit, blockreason.CompressedResponse,
		blockreason.BrowserShieldOversize, blockreason.BrowserShieldUninspectable, blockreason.RedactionFailure,
		blockreason.ParseError, blockreason.Timeout, blockreason.PatternUnavailable:
		return "This traffic couldn't be fully checked."
	case blockreason.EscalationLevel, blockreason.SessionAnomaly, blockreason.AirlockActive, blockreason.SessionBinding:
		return "This session is restricted."
	case blockreason.KillSwitchActive:
		return "Traffic is stopped by the operator."
	case blockreason.EnvelopeVerifyFailed, blockreason.OutboundEnvelopeFailed, blockreason.ReceiptEmissionFailed,
		blockreason.ResponseReceiptFailed, blockreason.AuthorityMismatch:
		return "A required verification step failed."
	default:
		return "Security policy doesn't allow this request."
	}
}

var blockCardTemplate = template.Must(template.New("block-card").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Blocked by Pipelock</title>
<style>
:root{color-scheme:light dark}
body{margin:0;min-height:100vh;display:grid;place-items:center;font:16px/1.5 system-ui,sans-serif}
main{box-sizing:border-box;width:min(34rem,100%);padding:1.5rem}
h1{font-size:1.4rem;margin:0 0 .5rem}
code{overflow-wrap:anywhere}
</style>
</head>
<body>
<main>
<h1>Blocked by Pipelock</h1>
<p>{{.Label}}</p>
{{- if .RequestID}}
<p>Reference ID: <code>{{.RequestID}}</code></p>
{{- end}}
{{- if .Lookup}}
<p>The operator can look this up with:<br><code>{{.Lookup}}</code></p>
{{- end}}
</main>
</body>
</html>
`))

func renderBlockCard(info blockreason.Info, style refusalStyle) []byte {
	card := struct{ Label, RequestID, Lookup string }{Label: blockCardLabel(info.Reason)}
	if receiptcontent.ValidRequestID(info.RequestID) {
		card.RequestID = info.RequestID
		if !style.omitLookup {
			card.Lookup = "pipelock explain event " + info.RequestID
		}
	}
	var page bytes.Buffer
	_ = blockCardTemplate.Execute(&page, card) // fixed template, string fields, in-memory writer
	return page.Bytes()
}

func setBlockCardHeaders(h http.Header) {
	// Validators and encodings copied from upstream describe another body.
	for _, name := range []string{"Content-Encoding", "Content-Length", "Etag", "Last-Modified"} {
		h.Del(name)
	}
	h.Set("Content-Type", mediaTypeHTML+"; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", blockCardCSP)
}

func writeBlockCard(w http.ResponseWriter, info blockreason.Info, style refusalStyle, status int) {
	setBlockCardHeaders(w.Header())
	_, _ = writeSyntheticResponse(w, status, renderBlockCard(info, style))
}
