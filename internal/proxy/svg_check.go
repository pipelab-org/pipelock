// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"errors"
	"net/http"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/shield"
)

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
	// recognizes UTF-16; it deliberately does not decode other legacy charsets.
	declared, err := shieldDeclaredCharset(contentType)
	if err != nil || (declared != "" && declared != "utf-8" && declared != "utf8" && !isUTF16Charset(declared)) {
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
