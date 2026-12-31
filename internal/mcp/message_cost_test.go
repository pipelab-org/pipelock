// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// BenchmarkMCPMessage isolates the two independently sized halves of tools/call.
// No requester scope: each iteration pays for a fresh field.
func BenchmarkMCPMessage(b *testing.B) {
	sc := benchScanner(b)
	const note = "In the north plot the green beans are ready for picking. In the orchard the tomatoes are still flowering. "
	for _, size := range []int{256, 1024, 3000, 4096, 16384, 65536} {
		for _, body := range []struct{ kind, prefix, suffix string }{
			{"json", `{"note":"`, `"}`}, {"html", "<article><p>", "</p></article>"}, {"prose", "", ""},
		} {
			text := body.prefix + strings.Repeat(note, size/len(note)+1)[:size-len(body.prefix)-len(body.suffix)] + body.suffix
			arg, err := json.Marshal(text)
			if err != nil {
				b.Fatal(err)
			}
			req := fmt.Appendf(nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"garden","arguments":{"note":%s}}}`, arg)
			reply := benchResponse(text)
			name := fmt.Sprintf("%s/%d", body.kind, size)
			b.Run("request/"+name, func(b *testing.B) {
				ctx := b.Context()
				b.SetBytes(int64(size))
				for b.Loop() {
					if v := ScanRequest(ctx, req, sc, config.ActionBlock, config.ActionBlock); !v.Clean {
						b.Fatal(v)
					}
				}
			})
			b.Run("reply/"+name, func(b *testing.B) {
				b.SetBytes(int64(size))
				for b.Loop() {
					if v := ScanResponse(reply, sc); !v.Clean {
						b.Fatal(v)
					}
				}
			})
		}
	}
}

func TestMCPSharedInputDecodes(t *testing.T) {
	sc := testInputScanner(t)
	secret := testSecretPrefix + "api03-" + strings.Repeat("A", 25)
	encoded := base64.StdEncoding.EncodeToString([]byte(secret))
	call := func(args string) string {
		return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"garden","arguments":` + args + `}}`
	}
	for _, tc := range []struct {
		name, raw        string
		reject, canceled bool
	}{
		{"ordinary", call(`{"note":"Garden report","other":"Garden report"}`), false, false},
		{"fields", call(fmt.Sprintf(`{"a":%q,"b":%q}`, testSecretPrefix, strings.TrimPrefix(secret, testSecretPrefix))), true, false},
		{"lines", call(fmt.Sprintf(`{"note":"report\n%s\nend"}`, secret)), true, false},
		{"escape", call(fmt.Sprintf(`{"note":"\u0073%s"}`, secret[1:])), true, false},
		{"base64", call(fmt.Sprintf(`{"note":%q}`, encoded)), true, false},
		{"split encoding", call(fmt.Sprintf(`{"a":%q,"b":%q}`, encoded[:9], encoded[9:])), true, false},
		{"hex", call(fmt.Sprintf(`{"note":%q}`, hex.EncodeToString([]byte(secret)))), true, false},
		{"notification", `{"jsonrpc":"2.0","method":"notifications/message","params":{"data":"hello"}}`, false, false},
		{"result", `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"garden"}]}}`, false, false},
		{"error", fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":%q}}`, secret), true, false},
		{"capacity", call("[" + strings.Repeat(`"field",`, maxPairwiseSplitFields) + `"last"]`), true, false},
		{"canceled", call(`{"note":"garden report"}`), true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.canceled {
				cancel()
			}
			raw := []byte(tc.raw)
			for _, action := range []string{config.ActionBlock, config.ActionWarn} {
				want := scanSingleInput(ctx, raw, sc, action, config.ActionBlock, "")
				got := ScanRequest(ctx, raw, sc, action, config.ActionBlock)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("%s: shared %+v, independent %+v", action, got, want)
				}
				if tc.reject && got.Clean {
					t.Fatalf("%s: expected a finding or incomplete scan", action)
				}
			}
		})
	}
}

func TestInputSplitOriginalAtoms(t *testing.T) {
	sc := testInputScanner(t)
	for _, args := range []string{
		`{"z":"41111111","a":"11111111"}`,
		`["4111",1111,1111,"1111"]`,
		`[4111,null,1111,1111,1111]`,
		`["4111\n1111","\u00311111111"]`,
		`{"note":"garden report","amount":123.45}`,
	} {
		raw := []byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"arguments":` + args + `}}`)
		fields := extract.AllStringsFromJSONResult(raw)
		strs := append(fields.Strings, "tools/call", "7")
		joined := joinStrings(strs)
		initial := scanner.TextDLPResult{Clean: true}
		want, partial := scanSplitSecret(t.Context(), raw, joined, sc, initial)
		got, gotPartial, _, _, _ := scanInputSplit(t.Context(), sc, initial, inputSplitViews{
			raw: raw, joined: joined, atoms: fields.Atoms, method: methodToolsCall, strs: strs, baseCount: len(fields.Strings),
		})
		if !reflect.DeepEqual(got, want) || gotPartial != partial {
			t.Errorf("different split result for %s", args)
		}
	}
}
