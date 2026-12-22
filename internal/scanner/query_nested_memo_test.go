// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"net/url"
	"reflect"
	"testing"
)

func TestNestedURLMemoParity(t *testing.T) {
	s := MustNew(benchConfig())
	defer s.Close()
	for _, ctx := range []context.Context{t.Context(), WithInboundDirection(t.Context())} {
		for _, raw := range []string{"a=ordinary&b=ordinary", "a=https%253A%252F%252F127.0.0.1", "a=" + base64.RawURLEncoding.EncodeToString([]byte("https://127.0.0.1")), "a=one&b=%25&c=two"} {
			parsed := &url.URL{Scheme: "https", Host: "api.vendor.example", RawQuery: raw}
			prior := &decodingMemo{scanCtx: ctx, inbound: inboundDirection(ctx), urlAccounting: true}
			_ = nestedURLCandidatesWithDecodes(raw, s.maxURLLength, prior)
			if len(prior.views) == 0 {
				t.Fatal("expected retained component decodes")
			}
			prior.incomplete = true // a prior stage's state must not leak into the nested verdict
			want := s.checkNestedURLs(ctx, parsed)
			got := s.checkNestedURLsWithDecodes(ctx, parsed, prior)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%q: got %+v, want %+v", raw, got, want)
			}
		}
	}
}
