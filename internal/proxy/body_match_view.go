// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"slices"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// Request-body match_view labels beyond the scanner's decoded-view names. They
// describe the shape of the surrounding text, never its content. Neither one
// says whether the match is a real credential: a sender can put one inside
// random-looking data.
const (
	matchViewOpaqueRun = "opaque_run"
	matchViewText      = "text"
)

// bodyMatchViews records, for each matched pattern, where it matched: text for
// a plaintext match, otherwise the scanner's decoded-view labels. When every
// match of a pattern depends on random-looking runs, the label is opaque_run.
//
// The scanner keeps one match per pattern and view, so a match inside random
// data could stand in for a second one elsewhere. The body is therefore scanned
// again with those runs blanked, and only a pattern that no longer matches is
// labeled opaque_run. Nothing is recorded unless a core pattern matched or the
// body action is block, so forwarded warn-only traffic never pays for this.
func bodyMatchViews(ctx context.Context, req BodyScanRequest, buf []byte, matches []scanner.TextDLPMatch) map[string][]string {
	if scanner.HasInspectionLimit(matches) ||
		!containsCoreFloorMatch(matches) && requestBodyDLPAction(matches, req.Action, req.PatternActions) != config.ActionBlock {
		return nil
	}
	text := string(buf)
	blanked := blankOpaqueRuns(text)
	if blanked == text {
		return dlpViewsByPattern(matches)
	}
	remainder := []byte(blanked)
	extracted := extractBodyTextForDLP(remainder, req)
	if extracted.Err != "" {
		return nil
	}
	var left []scanner.TextDLPMatch
	for _, view := range bodyDLPExtractionViews(remainder, extracted, nil) {
		left = append(left, scanBodyTextViewsForDLPWithAudience(ctx, req.Scanner, view, req.suppressTarget(), nil, nil, false, nil, "body", nil)...)
	}
	left = append(left, scanProviderOpaqueTextsForDLPWithAudience(ctx, req.Scanner, extracted.ProviderOpaqueTexts, req.suppressTarget(), nil, nil, false, nil, "body", nil)...)
	if ctx.Err() != nil || scanner.HasInspectionLimit(left) {
		return nil
	}
	views := dlpViewsByPattern(left)
	for _, m := range matches {
		if _, ok := views[m.PatternName]; !ok {
			views[m.PatternName] = []string{matchViewOpaqueRun}
		}
	}
	return views
}

// dlpViewsByPattern lists the views each pattern matched in. A plaintext match
// is repeated under decoded labels, so text replaces them.
func dlpViewsByPattern(matches []scanner.TextDLPMatch) map[string][]string {
	views := make(map[string][]string)
	for _, m := range matches {
		view := m.Encoded
		if view == "" {
			view = matchViewText
		}
		if view == matchViewText {
			views[m.PatternName] = []string{view}
		} else if !slices.Contains(views[m.PatternName], matchViewText) {
			views[m.PatternName] = append(views[m.PatternName], view)
		}
	}
	return views
}

// refusingMatchView joins the views of the patterns that stopped the request,
// the same ones its refusal reason names. Warn-only findings are left out.
func (r BodyScanResult) refusingMatchView(hostname string, cfg *config.Config, promptInjectionBlocked bool) string {
	if len(r.matchViews) == 0 {
		return ""
	}
	var views []string
	for _, name := range r.enforcingDLPNames(hostname, cfg, promptInjectionBlocked) {
		views = append(views, r.matchViews[name]...)
	}
	slices.Sort(views)
	return strings.Join(slices.Compact(views), ",")
}

// bodyRefusalDetail is bodyBlockDetail plus where the refusing patterns matched.
func bodyRefusalDetail(result BodyScanResult, hostname string, cfg *config.Config) audit.BlockDetail {
	detail := bodyBlockDetail(result)
	detail.MatchView = result.refusingMatchView(hostname, cfg, result.injectionEnforces(cfg))
	return detail
}

// blankOpaqueRuns replaces each unbroken base64 or base64url run that is long
// and random enough to be provider ciphertext or encoded binary with a space.
func blankOpaqueRuns(text string) string {
	var out strings.Builder
	kept := 0
	for i := 0; i < len(text); {
		if !isBase64Byte(text[i]) {
			i++
			continue
		}
		start := i
		for i < len(text) && isBase64Byte(text[i]) {
			i++
		}
		if !isProviderOpaqueCiphertext(text[start:i]) {
			continue
		}
		out.WriteString(text[kept:start])
		out.WriteByte(' ')
		kept = i
	}
	if kept == 0 {
		return text
	}
	out.WriteString(text[kept:])
	return out.String()
}

func isBase64Byte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' ||
		b == '+' || b == '/' || b == '-' || b == '_' || b == '='
}
