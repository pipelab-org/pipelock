// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package fileinspect recovers bounded text views from compressed files and archives.
// It makes no traffic-direction or enforcement decision and never rewrites input.
package fileinspect

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Limits are supplied by the consumer's existing byte and extraction-depth caps.
type Limits struct {
	MaxBytes int
	MaxDepth int
}

// Result distinguishes unsupported input from a recognized but incomplete file.
// Texts remain available on an incomplete read so findings are not lost.
type Result struct {
	Type         string
	Recognized   bool
	Complete     bool
	Reason       string
	Texts        []string
	ReadBytes    int
	Limited      bool
	EntryLimited bool
}

type walk struct {
	ctx           context.Context
	limits        Limits
	remaining     int
	entries       int
	result        *Result
	parsed        *zipArchive
	recurse       bool
	documentDepth int
	limited       bool
	entryLimited  bool
}

// Inspect reads raw uploads, including recognized self-extracting archives.
func Inspect(ctx context.Context, data []byte, limits Limits) Result {
	return inspect(ctx, data, limits, inspectOptions{Kind(data), limits.MaxBytes / centralHeaderBytes, limits.MaxDepth, true})
}

// InspectPrefix reads a wrapper at the beginning of a decoded view. Recovered
// streams may themselves be wrappers. The caller sends them through its walk.
func InspectPrefix(ctx context.Context, data []byte, limits Limits, entries, documentDepth int) Result {
	return inspect(ctx, data, limits, inspectOptions{PrefixKind(data), entries, documentDepth, false})
}

type inspectOptions struct {
	kind                   string
	entries, documentDepth int
	recurse                bool
}

func inspect(ctx context.Context, data []byte, limits Limits, opts inspectOptions) Result {
	kind := opts.kind
	if kind == "" {
		return Result{}
	}
	r := Result{Type: kind, Recognized: true}
	if ctx == nil || limits.MaxBytes < 0 {
		r.Reason = "invalid inspection budget"
		return r
	}
	w := walk{ctx: ctx, limits: limits, remaining: limits.MaxBytes, entries: opts.entries, result: &r, recurse: opts.recurse, documentDepth: opts.documentDepth}
	err := w.extract(data, kind, 0)
	if errors.Is(err, errWeakSignature) {
		// Not recognized, so no refusal; recovered text is still scanned.
		return Result{ReadBytes: limits.MaxBytes - w.remaining, Texts: r.Texts}
	}
	r.ReadBytes = limits.MaxBytes - w.remaining
	r.Complete = err == nil
	r.Limited = w.limited
	r.EntryLimited = w.entryLimited
	if err != nil {
		r.Reason = err.Error()
	}
	return r
}

// APPNOTE 4.3.12: fixed central header is 46 bytes. Charging records before
// the directory is parsed prevents attacker-controlled counts from allocating
// an index beyond the caller's metadata byte budget. No independent member cap is guessed.
const (
	odfDrawingNamespace = "urn:oasis:names:tc:opendocument:xmlns:drawing:1.0"
	xlinkNamespace      = "http://www.w3.org/1999/xlink"
)

const (
	centralHeaderBytes = 46
	endHeaderBytes     = 22 // APPNOTE 4.3.16.

	// APPNOTE 6.3.10 4.4.4 general purpose bits 0, 6 and 13, and bit 5.
	encryptionFlags = 1 | 1<<6 | 1<<13
	patchedDataFlag = 1 << 5
	// APPNOTE 6.3.10 extra field IDs: 0x0001 ZIP64 extended information
	// (4.5.3), 0x0017 Strong Encryption Header (4.5.12) and 0x9901 AE-x
	// encryption structure (4.6.1, APPENDIX E).
	zip64ExtraID            = 0x0001
	strongEncryptionExtraID = 0x0017
	aexEncryptionExtraID    = 0x9901
)

// MS-CFB 2.2 Compound File Header: Header Signature.
var compoundFileSignature = []byte{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r *contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

// XML character data joins formatting runs within paragraphs/cells. Paragraph,
// row and cell boundaries remain separators (ECMA-376 w:p/a:p and ODF text:p).
// All XML parts are scanned, including relationships, hidden sheets, notes,
// comments and metadata; no relationship is fetched and no macro is executed.
//
// OASIS ODF 1.3 Part 3 gives draw:frame alternative representations of one
// object. onImage reports a draw:image href and does not accept that member:
// a non-text member is read only when its bytes match a published signature.
func xmlText(data []byte, maxDepth int, onImage func(string)) (string, error) {
	d := xml.NewDecoder(bytes.NewReader(data))
	var out strings.Builder
	depth := 0
	for {
		token, err := d.Token()
		if errors.Is(err, io.EOF) {
			return out.String(), nil
		}
		if err != nil {
			// SyntaxError may quote element names or entity text from the file.
			// Reasons can reach logs and receipts; retain the failure class,
			// never document content.
			return "", fmt.Errorf("malformed package XML")
		}
		switch t := token.(type) {
		case xml.StartElement:
			depth++
			if depth > maxDepth {
				return "", fmt.Errorf("package XML exceeds extraction depth budget")
			}
			if onImage != nil && t.Name.Space == odfDrawingNamespace && t.Name.Local == "image" {
				for _, a := range t.Attr {
					if a.Name.Space == xlinkNamespace && a.Name.Local == "href" && !strings.Contains(a.Value, ":") {
						onImage(a.Value)
					}
				}
			}
		case xml.EndElement:
			depth--
			switch t.Name.Local {
			case "p", "h", "c", "row", "table-cell", "table-row":
				out.WriteByte('\n')
			}
		case xml.CharData:
			out.Write(t)
		case xml.Directive:
			return "", fmt.Errorf("package XML directive is not readable")
		}
	}
}
