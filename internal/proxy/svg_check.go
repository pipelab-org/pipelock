// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html/charset"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/shield"
)

// readsAsUTF8 reports whether a client that honors an HTTP charset label reads
// body exactly as UTF-8 does. That holds for UTF-8, and for plain ASCII under
// windows-1252, which is also what the WHATWG Encoding standard calls us-ascii
// and iso-8859-1. Other encodings are refused, not compared: some give ASCII
// bytes another meaning, and clients disagree about which.
func readsAsUTF8(label string, body []byte) bool {
	switch _, name := charset.Lookup(label); name {
	case "utf-8":
		return true
	case "windows-1252":
		return !bytes.ContainsFunc(body, func(r rune) bool { return r >= utf8.RuneSelf })
	default:
		return false
	}
}

// checkedSVG runs Browser Shield's SVG check, and nothing else of Shield, on a
// response that Shield isn't rewriting. validated is the same proof
// runShieldPipelineWithEncoding returns: the complete decoded document passed
// shield.ValidateSVG. The caller delivers the original bytes. refusal is set
// when the SVG was checked, or couldn't be checked whole, and must be refused.
// Both are zero for a response that isn't declared SVG or when the operator
// turned this delivery off; media policy then refuses a declared SVG.
func checkedSVG(cfg *config.Config, status int, headers http.Header, contentType string, body []byte, maxBytes int) (validated bool, refusal string) {
	if !isSVGContentType(contentType) && !responseHeadersDeclareSVG(headers) {
		return false, ""
	}
	if !cfg.MediaPolicy.ShouldDeliverCheckedSVG() {
		return false, ""
	}
	// A client can join a partial response with other ranges, so a fragment
	// that parses alone proves nothing about the document it builds.
	// A missing status is no proof that this is a complete final response.
	if status < http.StatusOK || status == http.StatusPartialContent || (maxBytes > 0 && len(body) > maxBytes) {
		return false, svgIncompleteValidationReason
	}
	if len(body) == 0 {
		return true, ""
	}
	// The HTTP charset controls the client's decoding too. The shared decoder
	// recognizes UTF-16; it deliberately does not decode other legacy charsets,
	// and accepts one only where it can't change how the bytes read.
	declared, err := shieldDeclaredCharset(contentType)
	if err != nil || (declared != "" && !isUTF16Charset(declared) && !readsAsUTF8(declared, body)) {
		return false, svgValidationRefusal(errors.New("unsupported SVG charset declaration"))
	}
	content, utf16, err := decodeShieldUTF16(body, contentType, shield.PipelineSVG)
	if err != nil {
		return false, svgValidationRefusal(errors.New("undecodable or contradictory SVG character encoding"))
	}
	if !utf16 {
		// A UTF-8 BOM is encoding metadata, not text outside the XML root.
		// Remove it only from the inspection view, never the delivered bytes.
		content = strings.TrimPrefix(string(body), "\ufeff")
		if isUTF16Charset(declared) || isUTF16Charset(embeddedCharsetDeclaration(content, shield.PipelineSVG)) {
			return false, svgValidationRefusal(errors.New("SVG charset declaration conflicts with its bytes"))
		}
	}
	if err := shield.ValidateSVG(content); err != nil {
		return false, svgValidationRefusal(err)
	}
	return true, ""
}
