// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"net/http"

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
	if len(body) == 0 {
		return true, ""
	}
	// A client can join a partial response with other ranges, so a fragment
	// that parses alone proves nothing about the document it builds.
	if status == http.StatusPartialContent || (maxBytes > 0 && len(body) > maxBytes) {
		return false, svgIncompleteValidationReason
	}
	content, utf16, err := decodeShieldUTF16(body, contentType, shield.PipelineSVG)
	if err != nil {
		return false, svgIncompleteValidationReason
	}
	if !utf16 {
		content = string(body)
	}
	if err := shield.ValidateSVG(content); err != nil {
		return false, svgValidationRefusal(err)
	}
	return true, ""
}
