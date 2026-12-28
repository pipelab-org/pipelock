// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html/charset"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/shield"
)

// readsAsUTF8 reports whether a client that honors an HTTP charset label reads
// body exactly as UTF-8 does. That holds for UTF-8 itself, and for a body of
// plain ASCII under any other encoding of the WHATWG Encoding standard that
// gives the bytes in body their ASCII meaning. ISO-2022-JP, UTF-16 and the standard's
// "replacement" encodings don't, and an unknown label such as UTF-7 proves
// nothing about how a client decodes.
func readsAsUTF8(label string, body []byte) bool {
	_, name := charset.Lookup(label)
	switch name {
	case "utf-8":
		return true
	case "", "replacement", "iso-2022-jp", "utf-16be", "utf-16le":
		return false
	}
	for _, b := range body {
		if b >= utf8.RuneSelf {
			return false
		}
		if name == "shift_jis" {
			// JIS X 0201 maps backslash and tilde to yen and overline in
			// XML decoders; ICU decoders also remap these control bytes.
			// None proves the same document across client decoders.
			switch b {
			case 0x1a, 0x1c, 0x5c, 0x7e, 0x7f:
				return false
			}
		}
	}
	return true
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
	// which are accepted only when every one of them reads the bytes alike.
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
