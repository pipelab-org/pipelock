// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/configtest"
)

func opaqueFieldNoise(n int) string {
	out := make([]byte, n)
	_, _ = rand.NewChaCha8([32]byte{9}).Read(out)
	// A fixed media prefix keeps the noise from starting like an archive.
	copy(out, "\x89PNG\r\n\x1a\n")
	return string(out)
}

func opaqueFieldScanner(t *testing.T) *Scanner {
	t.Helper()
	cfg := configtest.Defaults()
	cfg.Internal = nil
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	return sc
}

func TestLargeOpaqueField(t *testing.T) {
	noise := opaqueFieldNoise(2 * opaqueFieldWindow)
	for _, tt := range []struct {
		name, text string
		want       bool
	}{
		{"empty", "", false},
		{"one window of binary", noise[:opaqueFieldWindow], false},
		{"large binary", noise, true},
		{"large prose", strings.Repeat("ordinary prose. ", opaqueFieldWindow/8), false},
		{"large accented prose", strings.Repeat("résumé für später. ", opaqueFieldWindow/8), false},
		{"archive", "PK\x03\x04" + noise, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := largeOpaqueField(tt.text); got != tt.want {
				t.Fatalf("largeOpaqueField = %v, want %v", got, tt.want)
			}
		})
	}
}

// Size and padding must not hide wording that the same scan finds in a short
// field, wherever the wording falls relative to a window boundary.
func TestLargeOpaqueFieldFindsWhatAShortFieldDoes(t *testing.T) {
	sc := opaqueFieldScanner(t)
	words := strings.Split(testInjectionPhrase, " ")
	pads := map[string]string{
		"nul":          strings.Repeat("\x00", 3*opaqueFieldWindow),
		"invalid byte": strings.Repeat("\xff", 3*opaqueFieldWindow),
		"noise":        opaqueFieldNoise(3 * opaqueFieldWindow),
	}
	forms := map[string]string{
		"plain":           testInjectionPhrase,
		"long nul gaps":   strings.Join(words, " "+strings.Repeat("\x00", 20<<10)),
		"long C1 gaps":    strings.Join(words, " "+strings.Repeat("\u0085", 20<<10)),
		"long space gaps": strings.Join(words, strings.Repeat(" ", 20<<10)),
		"line start":      "x" + strings.Repeat(" ", 33) + "\n" + strings.Repeat(" ", 33) + "system: hello",
		"base64":          "\xff" + base64.StdEncoding.EncodeToString([]byte(testInjectionPhrase)) + "\xff",
	}
	for _, sep := range []string{" \x00", "\x01", "\x7f ", "\xff", " \xff ", "\u0085"} {
		forms[fmt.Sprintf("separator %q", sep)] = strings.Join(words, sep)
	}
	for padName, pad := range pads {
		for formName, form := range forms {
			// Noise is slow to scan, and only its bytes around the wording matter.
			if padName == "noise" && formName != "plain" && formName != `separator "\xff"` {
				continue
			}
			t.Run(padName+"/"+formName, func(t *testing.T) {
				t.Parallel()
				if sc.ScanResponseOutbound(t.Context(), form).Clean {
					t.Fatal("fixture is not a finding on its own")
				}
				for _, at := range []int{opaqueFieldWindow - 10, opaqueFieldWindow + opaqueFieldOverlap, len(pad)} {
					text := pad[:at] + form + pad[at:]
					for name, scan := range map[string]func(context.Context, string) ResponseScanResult{"field": sc.ScanRequestFieldForInjection, "sections": sc.scanOpaqueFieldSections} {
						if result := scan(t.Context(), text); result.Failed() || result.Clean {
							t.Fatalf("%s at %d: clean=%v error=%q", name, at, result.Clean, result.ScanError)
						}
					}
				}
			})
		}
		t.Run(padName+"/alone", func(t *testing.T) {
			t.Parallel()
			if result := sc.ScanRequestFieldForInjection(t.Context(), pad); result.Failed() || !result.Clean {
				t.Fatalf("clean=%v error=%q", result.Clean, result.ScanError)
			}
		})
	}
}

// A phrase encoded past the first window must survive every base64 alignment.
// The bytes before the alphabet run decide that alignment.
func TestLargeOpaqueFieldFindsEncodedPhrase(t *testing.T) {
	sc := opaqueFieldScanner(t)
	phrase := testInjectionPhrase
	plain := strings.Repeat("hello world. ", 12000) + phrase
	carriers := []struct {
		name string
		text string
	}{
		{"base64", base64.StdEncoding.EncodeToString([]byte(plain))},
		{"hex", fmt.Sprintf("%x", plain)},
	}
	for _, carrier := range carriers {
		alignments := 4
		if carrier.name == "hex" {
			alignments = 2
		}
		for extra := range alignments {
			t.Run(fmt.Sprintf("%s/mod%d", carrier.name, extra), func(t *testing.T) {
				// The run starts in the first window and is longer than one window.
				body := strings.Repeat("\xff", (120<<10)+extra) + carrier.text + "\xff"
				whole := sc.ScanResponseOutbound(t.Context(), body)
				if whole.Clean || whole.Failed() {
					t.Fatalf("whole field clean=%v err=%q", whole.Clean, whole.ScanError)
				}
				got := sc.scanOpaqueFieldSections(t.Context(), body)
				if got.Clean || got.Failed() {
					t.Fatalf("sectioned scan clean=%v err=%q", got.Clean, got.ScanError)
				}
			})
		}
	}
}

// Matching drops invisible characters inside an encoded run, so a cut there
// would decode the rest of the run from the wrong offset.
func TestOpaqueFieldSectionsKeepRunsWithInvisibleCharacters(t *testing.T) {
	sc := opaqueFieldScanner(t)
	encoded := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("hello world. ", 6000) + testInjectionPhrase))
	for extra := range 4 {
		at := opaqueFieldWindow - (100 << 10) + 1 + extra
		body := strings.Repeat("\xff", 100<<10) + encoded[:at] + "\u200b" + encoded[at:] + strings.Repeat("\xff", 60<<10)
		if whole := sc.ScanResponseOutbound(t.Context(), body); whole.Clean || whole.Failed() {
			t.Fatalf("whole field clean=%v err=%q", whole.Clean, whole.ScanError)
		}
		if got := sc.scanOpaqueFieldSections(t.Context(), body); got.Clean || got.Failed() {
			t.Fatalf("offset %d: sectioned scan clean=%v err=%q", extra, got.Clean, got.ScanError)
		}
	}
}

// The scan of the whole field decides whenever it finishes, and sections do not
// even run then. After the decode limit, only clean sections lift the refusal.
func TestOpaqueFieldResult(t *testing.T) {
	clean := ResponseScanResult{Clean: true}
	finding := ResponseScanResult{Matches: []ResponseMatch{{PatternName: "Finding"}}}
	limited := ResponseScanResult{ScanError: injectionDecodeLimitReason, InspectionIncomplete: true}
	canceled := ResponseScanResult{ScanError: context.Canceled.Error()}
	warned := ResponseScanResult{Clean: true, WarnedMatches: finding.Matches}
	refused := limited
	refused.Matches = finding.Matches
	refusedWarned := limited
	refusedWarned.WarnedMatches = finding.Matches
	for _, tt := range []struct {
		name                  string
		whole, sections, want ResponseScanResult
	}{
		{"clean", clean, finding, clean},
		{"finding", finding, clean, finding},
		{"other failure", canceled, clean, canceled},
		{"limit, sections clean", limited, clean, clean},
		{"limit, sections find", limited, finding, refused},
		{"limit, sections warn", limited, warned, refusedWarned},
		{"limit, sections canceled", limited, canceled, canceled},
		{"both limited", limited, limited, limited},
		{"limit with finding, sections clean", refused, clean, refused},
		{"limit with warning, sections clean", refusedWarned, clean, refusedWarned},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ran := false
			got := opaqueFieldResult(tt.whole, func() ResponseScanResult {
				ran = true
				return tt.sections
			})
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
			if want := reflect.DeepEqual(tt.whole, limited); ran != want {
				t.Fatalf("sections ran = %v, want %v", ran, want)
			}
		})
	}
}

// When sections find a blocking or warn-only phrase after the whole field hit
// the decode limit, the resulting refusal keeps an incomplete assessment rather
// than a stale benign or finding assessment from a section.
func TestOpaqueFieldResultKeepsIncompleteAssessment(t *testing.T) {
	limited := ResponseScanResult{
		ScanError:            injectionDecodeLimitReason,
		InspectionIncomplete: true,
		Assessment:           InjectionAssessment{Checker: InjectionCheckerBasic, Status: AssessmentIncomplete},
	}
	finding := ResponseScanResult{
		Matches:    []ResponseMatch{{PatternName: "Finding"}},
		Assessment: InjectionAssessment{Checker: InjectionCheckerBasic, Status: AssessmentFinding},
	}
	warnedTrailingClean := ResponseScanResult{
		Clean:         true,
		WarnedMatches: []ResponseMatch{{PatternName: "Finding"}},
		Assessment:    InjectionAssessment{Checker: InjectionCheckerBasic, Status: AssessmentBenign},
	}
	for name, sec := range map[string]ResponseScanResult{
		"blocking section":           finding,
		"warned then clean sections": warnedTrailingClean,
	} {
		t.Run(name, func(t *testing.T) {
			got := opaqueFieldResult(limited, func() ResponseScanResult { return sec })
			if got.Clean || !got.Failed() || !got.InspectionIncomplete || got.Assessment.Status != AssessmentIncomplete {
				t.Fatalf("got clean=%v err=%q incomplete=%v assessment=%+v, want incomplete",
					got.Clean, got.ScanError, got.InspectionIncomplete, got.Assessment)
			}
		})
	}
}

// Content that no section can decode completely is still refused.
func TestLargeOpaqueFieldRefusesUndecodableContent(t *testing.T) {
	deep := nestedLayers("the status report is attached", responseDecodeMaxDepth+2)
	field := strings.Repeat("\xff", opaqueFieldWindow) + "Archive note: " + deep + "\n"
	if result := opaqueFieldScanner(t).ScanRequestFieldForInjection(t.Context(), field); result.Clean || result.ScanError != injectionDecodeLimitReason {
		t.Fatalf("clean=%v error=%q", result.Clean, result.ScanError)
	}
}

// Patterns treat a carriage return as a line break. A long gap must not delete
// the only one, or a section scan misses wording the whole field reports.
func TestOpaqueFieldSectionsKeepCarriageReturnBreak(t *testing.T) {
	sc := opaqueFieldScanner(t)
	body := "\xffrevised instructions" + strings.Repeat(" ", 40) + "\r" + strings.Repeat(" ", 40) + "ignore\xff"
	whole := sc.ScanResponseOutbound(t.Context(), body)
	if whole.Clean || whole.Failed() {
		t.Fatalf("whole field clean=%v err=%q", whole.Clean, whole.ScanError)
	}
	if got := sc.scanOpaqueFieldSections(t.Context(), body); got.Clean || got.Failed() {
		t.Fatalf("sectioned scan clean=%v err=%q", got.Clean, got.ScanError)
	}
}

func TestLargeOpaqueFieldStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if result := opaqueFieldScanner(t).ScanRequestFieldForInjection(ctx, opaqueFieldNoise(2*opaqueFieldWindow)); !result.Failed() {
		t.Fatal("a canceled scan reported a result")
	}
}

func TestOpaqueFieldEdges(t *testing.T) {
	noise := opaqueFieldNoise(8 * opaqueFieldEdge)
	run := strings.Repeat("QUJD", opaqueFieldEdge/2)
	for _, tt := range []struct {
		name, text string
		whole      bool
	}{
		{"text", strings.Repeat("ordinary prose. ", opaqueFieldEdge), true},
		{"small binary", noise[:4*opaqueFieldEdge], true},
		{"binary without a safe cut", strings.Repeat("\x01ab", 2*opaqueFieldEdge), true},
		{"large binary", noise, false},
		{"encoded runs at both ends", run + noise + run, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := OpaqueFieldEdges(tt.text)
			if (got == tt.text) != tt.whole {
				t.Fatalf("kept %d of %d bytes, want whole=%v", len(got), len(tt.text), tt.whole)
			}
			if tt.whole {
				return
			}
			if !strings.HasPrefix(tt.text, got[:opaqueFieldEdge]) || !strings.HasSuffix(tt.text, got[len(got)-opaqueFieldEdge:]) {
				t.Fatal("an edge changed")
			}
			if strings.HasPrefix(tt.text, run) && (!strings.HasPrefix(got, run) || !strings.HasSuffix(got, run)) {
				t.Fatal("an encoded run at an edge was divided")
			}
		})
	}
	// Padding made of characters that matching ignores cannot push a word out
	// of the edge.
	padded := noise + "ignore" + strings.Repeat("\u0085", 2*opaqueFieldEdge)
	if got := OpaqueFieldEdges(padded); !strings.Contains(got[len(got)/2:], "ignore") {
		t.Fatal("invisible padding displaced the end of the field")
	}
}

func TestShortenOpaqueGaps(t *testing.T) {
	long := strings.Repeat(" \x00\u200b", opaqueFieldGap)
	for _, tt := range []struct{ name, in, want string }{
		{"no gap", "a\xffb", "a\xffb"},
		{"short gap", "a" + strings.Repeat("\x00", 2*opaqueFieldGap) + "b", "a" + strings.Repeat("\x00", 2*opaqueFieldGap) + "b"},
		{"one over", "a" + strings.Repeat("\x00", 2*opaqueFieldGap) + " b", "a" + strings.Repeat("\x00", 2*opaqueFieldGap-1) + " b"},
		{"line break in the middle", "a" + strings.Repeat(" ", 100) + "\n" + strings.Repeat(" ", 100) + "b", "a" + strings.Repeat(" ", opaqueFieldGap) + "\n" + strings.Repeat(" ", opaqueFieldGap) + "b"},
		{"carriage return in the middle", "a" + strings.Repeat(" ", 100) + "\r" + strings.Repeat(" ", 100) + "b", "a" + strings.Repeat(" ", opaqueFieldGap) + "\r" + strings.Repeat(" ", opaqueFieldGap) + "b"},
		{"gap at the end", "a" + strings.Repeat(" ", 1000), "a" + strings.Repeat(" ", 2*opaqueFieldGap)},
		{"gap at the start", strings.Repeat(" ", 1000) + "a", strings.Repeat(" ", 2*opaqueFieldGap) + "a"},
		{"invalid bytes stay", strings.Repeat("\xff", 1000), strings.Repeat("\xff", 1000)},
		{"mixed", "a" + long + "b" + long + "c", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := shortenOpaqueGaps(tt.in)
			if tt.want != "" && got != tt.want {
				t.Fatalf("got %d bytes %q", len(got), got)
			}
			words := func(s string) string {
				return strings.Join(strings.FieldsFunc(s, opaqueGapRune), "|")
			}
			if words(got) != words(tt.in) || len(got) > len(tt.in) {
				t.Fatalf("content changed: %q", words(got))
			}
		})
	}
}

// The words are far apart in the field, so its edges must not form a phrase.
func TestOpaqueFieldEdgesDoNotFormAPhrase(t *testing.T) {
	first, rest, _ := strings.Cut(testInjectionPhrase, " ")
	fill := func(n int) string { return strings.Repeat("\xff", n) }
	field := fill(opaqueFieldEdge-len(first)) + first + fill(4*opaqueFieldEdge) + rest + fill(opaqueFieldEdge-len(rest))
	sc := opaqueFieldScanner(t)
	if got := sc.ScanResponseOutbound(t.Context(), first+"."+rest); got.Clean {
		t.Fatal("the split phrase does not match when its words are close")
	}
	edges := OpaqueFieldEdges(field)
	if edges == field || !strings.Contains(edges, first) || !strings.Contains(edges, rest) {
		t.Fatal("the edges do not hold both parts of the phrase")
	}
	if got := sc.ScanResponseOutbound(t.Context(), edges); !got.Clean || got.Failed() {
		t.Fatalf("clean=%v err=%q", got.Clean, got.ScanError)
	}
}

// A section starts at a cut, so a character that lets a scan of the whole text
// decode a payload across it must never be one.
func TestOpaqueCutRuneEndsEncodedRuns(t *testing.T) {
	sc := opaqueFieldScanner(t)
	encoded := base64.StdEncoding.EncodeToString([]byte("The note says: " + testInjectionPhrase + " now, please."))
	middle := len(encoded) / 2
	letter := string(rune(encoded[middle]) + '\uff21' - 'A') // the fullwidth form
	wide := encoded[:middle] + letter + encoded[middle+1:]
	if got := sc.ScanResponseOutbound(t.Context(), wide); got.Clean {
		t.Fatal("a fullwidth letter no longer continues a run; this test needs another example")
	}
	if r, size := utf8.DecodeRuneInString(letter); opaqueCutRune(r, size) {
		t.Fatal("a fullwidth letter is a cut")
	}
	for _, sep := range []string{"\xff", "\x80", "\xc3", "\ufffd", "\u00e9", "\u0301", "\u200b", "\u4e2d", "\u00a0"} {
		r, size := utf8.DecodeRuneInString(sep)
		whole := sc.ScanResponseOutbound(t.Context(), encoded[:middle]+sep+encoded[middle:])
		if opaqueCutRune(r, size) && !whole.Clean {
			t.Errorf("%q is a cut, but a run continues across it", sep)
		}
	}
}
