// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/url"
	"reflect"
	"testing"
)

func TestKnownTextProjectionParity(t *testing.T) {
	secrets := append([]string(nil), knownSecretEncodingSecrets...)
	for i := range 24 {
		secrets = append(secrets, fmt.Sprintf("synthetic-overlapping-value-%03d", i))
	}
	fast := knownSecretEncodingScanner(t, secrets)
	ref := knownSecretEncodingScanner(t, secrets)
	ref.knownSecretEncodings = nil
	rng := newTestRand(49)
	for i, secret := range secrets {
		other := secrets[(i+1)%len(secrets)]
		cases := knownSecretEncodingTexts(rng, secret, other)
		cases = append(cases, url.QueryEscape(secret+" "+other),
			base64.StdEncoding.EncodeToString([]byte("nested value: "+secret+".")),
			other+" "+secret)
		for j, text := range cases {
			got := fast.ScanTextForDLP(t.Context(), text)
			want := ref.ScanTextForDLP(t.Context(), text)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("secret %d fixture %d differs", i, j)
			}
			if i == 0 && j == 0 && got.Clean {
				t.Fatal("whole value accepted")
			}
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got := fast.ScanTextForDLP(ctx, secrets[0])
	if !got.Incomplete || !reflect.DeepEqual(got, ref.ScanTextForDLP(ctx, secrets[0])) {
		t.Fatal("canceled result differs or complete")
	}
}
