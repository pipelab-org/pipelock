// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// A key split over events is found in the text the events add up to.
func TestAWSKeySplitOverSSEEvents(t *testing.T) {
	sc, cfg := defaultStreamScanner(t)
	t.Cleanup(sc.Close)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	left, right := "ref "+key[:9], key[9:]+" end"
	chance := "blob " + strings.Repeat("xY7", 8) + "aKiA" + "q9W8e7R6t5Y4u3I2" + "Zz9"
	for name, tc := range map[string]struct {
		body    string
		blocked bool
	}{
		"raw":                   {"data: " + left + "\n\ndata: " + right + "\n\n", true},
		"fields":                {sseStream(t, chatCompletionChunk, left, right), true},
		"many fields":           {sseStream(t, chatCompletionChunk, "ref ", key[:3], key[3:7], key[7:15], key[15:], " end"), true},
		"metadata":              {"event: " + left + "\ndata: " + right + "\n\n", true},
		"metadata around retry": {"event: " + left + "\nretry: 1500\ndata: " + right + "\n\n", true},
		"id":                    {"id: " + left + "\ndata: " + right + "\n\n", true},
		"lookalike, then text":  {sseStream(t, chatCompletionChunk, chance, "next"), false},
		"lookalike over events": {sseStream(t, chatCompletionChunk, chance[:38], chance[38:]), false},
		"streamed words":        {sseStream(t, chatCompletionChunk, "Southeast", " Asia", " Pacific", " region", " planning", " notes"), false},
		"words without a space": {sseStream(t, chatCompletionChunk, "Asia", "Pacific", "Regional", "Planning"), false},
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			err := ScanGenericSSEStreamWithOptions(t.Context(), strings.NewReader(tc.body), &out, nil, sc, &cfg.ResponseScanning.SSEStreaming, GenericSSEScanOptions{})
			if blocked := errors.Is(err, ErrSSEStreamFinding); blocked != tc.blocked || !tc.blocked && err != nil {
				t.Fatalf("blocked = %v, want %v (err=%v)", blocked, tc.blocked, err)
			}
		})
	}
}

// The fields and data lines of an event are separate values. One beside a split
// key must not hide where the key starts or ends, in one event or over several.
func TestAWSKeySplitOverSSEValues(t *testing.T) {
	sc, cfg := defaultStreamScanner(t)
	t.Cleanup(sc.Close)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	first, second := key[:9], key[9:]
	escaped := `\u0041` + key[1:]
	stream := func(events ...string) string { return strings.Join(events, "\n\n") + "\n\n" }
	// Only the values show these two. The joined text has no edge for the key.
	long := []string{"data: PREV\ndata: " + key[:9] + "&#" + strings.Repeat("0", 9000), "event: " + fmt.Sprint(int(key[9])) + ";" + key[10:] + "\ndata: NEXT"}
	afterCase := []string{"data: " + strings.Repeat("a", 4096) + first, "event: " + second + "\ndata: NEXT"}
	padded := []string{"data: PREV"}
	for chunk := range slices.Chunk([]byte("&#"+strings.Repeat("0", 4000)+"65;"+key[1:]), 32) {
		padded = append(padded, "data: "+string(chunk))
	}
	padded = append(padded, "data: NEXT")
	letters := []string{"data: NOISE"}
	for _, letter := range key {
		letters = append(letters, fmt.Sprintf("data: \\u%04x", letter))
	}
	letters = append(letters, "data: NEXT")
	for name, tc := range map[string]struct {
		body  string
		found bool
	}{
		"data after an event name":        {stream("event: NOISE\ndata: " + first + "\ndata: " + second), true},
		"data after data":                 {stream("data: NOISE\ndata: " + first + "\ndata: " + second + "\ndata: NEXT"), true},
		"data after a retry text":         {stream("retry: NOISE\ndata: " + first + "\ndata: " + second), true},
		"data over two events":            {stream("data: NOISE\ndata: "+first, "data: "+second+"\ndata: NEXT", "data: more"), true},
		"event and data":                  {stream("event: " + first + "\ndata: " + second + "\ndata: NEXT"), true},
		"event and data around a retry":   {stream("retry: NOISE\nevent: " + first + "\ndata: " + second), true},
		"event and data in the prefix":    {stream("event: " + key[:2] + "\ndata: " + key[2:] + "\ndata: NEXT"), true},
		"event and data over two events":  {stream("event: "+first+"\nretry: 1500", "data: "+second+"\ndata: NEXT"), true},
		"id and data":                     {stream("id: " + first + "\ndata: " + second + "\ndata: NEXT"), true},
		"retry and data":                  {stream("retry: " + first + "\ndata: " + second + "\ndata: NEXT"), true},
		"named events":                    {stream("event: MSG\ndata: "+first, "event: MSG\ndata: "+second), true},
		"lowercase event and data":        {stream("event: " + strings.ToLower(first) + "\ndata: " + strings.ToLower(second) + "\ndata: next"), true},
		"escaped prefix in an event name": {stream("event: " + escaped[:9] + "\ndata: " + escaped[9:] + "\ndata: NEXT"), true},
		"escaped prefix in an id":         {stream("id: " + escaped[:9] + "\ndata: " + escaped[9:] + "\ndata: NEXT"), true},
		"escaped prefix in the data":      {stream("event: " + key[:1] + "\ndata: " + `\u004b` + key[2:] + "\ndata: NEXT"), true},
		"escaped prefix in named events":  {stream("event: MSG\ndata: "+escaped[:12], "event: MSG\ndata: "+escaped[12:]), true},
		"spaced prefix":                   {stream("event: " + key[:1] + "\ndata: " + key[1:2] + " " + key[2:3] + " " + key[3:9] + "\ndata: " + second + "\ndata: NEXT"), true},
		"spaced prefix over two events":   {stream("event: MSG\ndata: "+key[:2]+" "+key[2:9], "event: MSG\ndata: "+second+"\ndata: NEXT"), true},
		"invisible character in a prefix": {stream("event: " + key[:2] + "\u200b" + key[2:9] + "\ndata: " + second + "\ndata: NEXT"), true},
		"lookalike letter in a prefix":    {stream("event: \u0410" + key[1:9] + "\ndata: " + second + "\ndata: NEXT"), true},
		"escape cut by the data":          {stream("event: %\ndata: 41" + key[1:] + "\ndata: NEXT"), true},
		"JSON escape cut by the data":     {stream("id: " + `\u00` + "\ndata: 41" + key[1:] + "\ndata: NEXT"), true},
		"escape cut by two events":        {stream("data: PREV\ndata: &#6", "data: 5;"+key[1:9]+"\ndata: "+second+"\ndata: NEXT"), true},
		"escaped letter by letter":        {stream(letters...), true},
		"names between noisy events":      {stream("event: MSG\ndata: NOISE", "event: MSG\ndata: "+first, "event: MSG\ndata: "+second, "event: MSG\ndata: NEXT"), true},
		"key after a long lowercase text": {stream(afterCase...), true},
		"padded escape past 4 KB":         {stream(long...), true},
		"padded escape in small events":   {stream(padded...), true},
		"regions":                         {stream("event: ASIA\ndata: PACIFIC\ndata: OFFICES\ndata: NORTH", "data: Asia"), false},
		"ordinary events":                 {stream("event: content_block_delta\ndata: kiarostami", "event: media\ndata: siamese cats"), false},
		"inside longer values":            {stream("data: NOISE" + first + "\ndata: " + second + "NEXT"), false},
		"start cut off from a longer run": {stream("data: "+strings.Repeat("X", 119)+first, "data: "+second+"\ndata: NEXT"), false},
	} {
		t.Run(name, func(t *testing.T) {
			settings := cfg.ResponseScanning.SSEStreaming
			settings.Action = config.ActionBlock
			var out bytes.Buffer
			err := ScanGenericSSEStreamWithOptions(t.Context(), strings.NewReader(tc.body), &out, nil, sc, &settings, GenericSSEScanOptions{})
			if tc.found != errors.Is(err, ErrSSEStreamFinding) || !tc.found && err != nil {
				t.Errorf("block: found = %v, want %v (err=%v)", errors.Is(err, ErrSSEStreamFinding), tc.found, err)
			}
			settings.Action = config.ActionWarn
			warned := 0
			err = ScanGenericSSEStreamWithOptions(t.Context(), strings.NewReader(tc.body), &out, nil, sc, &settings, GenericSSEScanOptions{OnFinding: func(error) { warned++ }})
			want := 0
			if tc.found {
				want = 1 // reported once, not again by each later event
			}
			if err != nil || warned != want {
				t.Errorf("warn: %d findings, want %d (err=%v)", warned, want, err)
			}
		})
	}
}

// Only a delay in a retry field is left out of the joined view. Any other text
// there could be the first half of a secret.
func TestSSESecretSplitOverRetryAndData(t *testing.T) {
	sc, cfg := defaultStreamScanner(t)
	t.Cleanup(sc.Close)
	key := "sk-ant-" + "api03-" + strings.Repeat("A", 40)
	for name, body := range map[string]string{
		"one event":  "retry: " + key[:16] + "\ndata: " + key[16:] + "\n\n",
		"two events": "retry: " + key[:16] + "\n\ndata: " + key[16:] + "\n\n",
	} {
		var out bytes.Buffer
		err := ScanGenericSSEStreamWithOptions(t.Context(), strings.NewReader(body), &out, nil, sc, &cfg.ResponseScanning.SSEStreaming, GenericSSEScanOptions{})
		if !errors.Is(err, ErrSSEStreamFinding) {
			t.Errorf("%s: split secret forwarded: %v", name, err)
		}
	}
	for value, want := range map[string]bool{"retry: 1500": true, "retry:0": true, "retry: 9999999999": true, "retry: 99999999999": false, "retry: 15a": false, "retry:": false, "data: 1500": false} {
		if got := isSSERetryDelay(value); got != want {
			t.Errorf("isSSERetryDelay(%q) = %v, want %v", value, got, want)
		}
	}
}

func TestAWSKeySplitOverA2AEvents(t *testing.T) {
	sc, cfg := defaultStreamScanner(t)
	t.Cleanup(sc.Close)
	cfg.A2AScanning.Enabled = true
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	for _, tc := range []struct {
		name    string
		parts   []string
		blocked bool
	}{
		{"two events", []string{"ref " + key[:9], key[9:] + " end"}, true},
		{"three events", []string{"ref " + key[:3], key[3:16], key[16:] + " end"}, true},
		{"after other events", []string{"first ", "second ", key[:9], key[9:], " last"}, true},
		{"whole beside other characters", []string{"first ", "HELLO7" + key + "9WORLD", " last"}, false},
		{"lookalike in one event", []string{"blob " + strings.Repeat("xY7", 8) + "aKiA" + "q9W8e7R6t5Y4u3I2" + "Zz9", "next"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			err := ScanA2AStream(t.Context(), strings.NewReader(a2aStream(t, artifactUpdate, tc.parts...)), &out, nil, sc, &cfg.A2AScanning)
			if blocked := errors.Is(err, ErrA2AStreamFinding); blocked != tc.blocked || !tc.blocked && err != nil {
				t.Fatalf("blocked = %v, want %v (err=%v)", blocked, tc.blocked, err)
			}
		})
	}
}

// The values of a tool call are scanned joined, in the order of their names. A
// key split over them is found whatever the names are and whatever value comes
// next. Values that only a deleted line break joins are not a key.
func TestAWSKeyInToolCallValues(t *testing.T) {
	sc := testInputScanner(t)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	call := func(args string) []byte {
		return []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{` + args + `}}}`)
	}
	for _, tc := range []struct {
		name, args string
		clean      bool
	}{
		{"key in three values", fmt.Sprintf(`"part_1":%q,"part_2":%q,"part_3":%q,"part_4":"NEXT"`, key[:6], key[6:13], key[13:]), false},
		{"key in three values with short names", fmt.Sprintf(`"a":%q,"b":%q,"c":%q,"d":"NEXT"`, key[:6], key[6:13], key[13:]), false},
		{"key in three values after another", fmt.Sprintf(`"part_0":"PREV7","part_1":%q,"part_2":%q,"part_3":%q`, key[:6], key[6:13], key[13:]), false},
		{"key in two values out of order", fmt.Sprintf(`"z_first":%q,"a_second":%q,"m_other":"NEXT"`, key[:9], key[9:]), false},
		{"percent escape across values", fmt.Sprintf(`"part_0":"HELLO7","part_1":"%%4","part_2":%q,"part_3":%q,"part_4":"9WORLD"`, "1"+key[1:9], key[9:]), false},
		{"HTML escape across values", fmt.Sprintf(`"part_0":"HELLO7","part_1":"&#6","part_2":%q,"part_3":%q,"part_4":"9WORLD"`, "5;"+key[1:9], key[9:]), false},
		{"nested HTML across values", fmt.Sprintf(`"part_0":"HELLO7","part_1":"&am","part_2":%q,"part_3":%q,"part_4":"9WORLD"`, "p;#65;"+key[1:9], key[9:]), false},
		{"region and segment", `"region":"Asia","segment":"Enterprise"`, true},
		{"country details", `"continent":"Asia","country":"Japan","currency":"JPY","language":"Japanese"`, true},
		{"country, then a code", `"country":"Slovakia","code":"Q9W8E7R6T5Y4U3I2"`, true},
		{"region and an ID with dashes", `"region":"Asia","request_id":"3f2b8c1e-77aa-4c1d-9b0e-112233445566"`, true},
		{"sentence, then a name and an ID", `"note":"Shipments to Southeast Asia.","order_id":"ORD-20261228-XK4471"`, true},
		{"role ID", `"role":"AROA` + `Q2W3E4R5T6Y7U2I3O","session":"abc"`, true},
	} {
		if verdict := ScanRequest(t.Context(), call(tc.args), sc, config.ActionBlock, config.ActionBlock); verdict.Clean != tc.clean {
			t.Errorf("%s: clean = %v, want %v (%+v)", tc.name, verdict.Clean, tc.clean, verdict.Matches)
		}
	}
}

// A sentence that ends in "Asia" is not half a key, whatever ID the event
// carries next to it.
func TestAWSKeyA2AOrdinaryTextPasses(t *testing.T) {
	stream, cfg := defaultStreamScanner(t)
	t.Cleanup(stream.Close)
	cfg.A2AScanning.Enabled = true
	for _, text := range []string{"We expanded into Southeast Asia", "Offices: Prague, Bratislava Slovakia"} {
		var out bytes.Buffer
		body := strings.ReplaceAll(a2aStream(t, artifactUpdate, text), `"contextId":"c1"`, `"contextId":"ctx01HQA3TX7K9M2PQRSTV"`)
		if err := ScanA2AStream(t.Context(), strings.NewReader(body), &out, nil, stream, &cfg.A2AScanning); err != nil {
			t.Errorf("A2A event with the text %q: %v", text, err)
		}
	}
}

func TestAWSKeyLastValues(t *testing.T) {
	for name, tc := range map[string]struct {
		text string
		size int
		want string
	}{
		"all of it":            {"one\ntwo", 9, "one\ntwo"},
		"at a value":           {"previous\nfragment", 8, "\nfragment"},
		"inside a word":        {"previousfragment", 8, "sfragment"},
		"breaks are not bytes": {"a\nb\nc\nd", 3, "\nb\nc\nd"},
		"nothing":              {"previous", 0, ""},
	} {
		if got := lastValues(tc.text, tc.size); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// Servers send events without a value to keep a stream open.
func TestAWSKeyValuesStayBounded(t *testing.T) {
	var keys sseAWSKeys
	keys.next("data: hello", "", "")
	for range 5000 {
		keys.next("data:", "hello", "hello")
	}
	if n := len(keys.all) + len(keys.data); n > 2*len("\nhello") {
		t.Errorf("%d bytes kept after empty events", n)
	}
	joined := ""
	for range 3 * normalize.StreamTailMaxBytes / 1000 {
		event := strings.Repeat("0", 1000)
		keys.next("data: "+event, joined, joined)
		joined = (joined + event)[max(0, len(joined)+len(event)-normalize.StreamTailMaxBytes):]
	}
	if n := len(keys.all) + len(keys.data); n > 2*(normalize.StreamTailMaxBytes+100) {
		t.Errorf("%d bytes kept", n)
	}
}
