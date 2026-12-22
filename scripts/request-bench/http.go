// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/blockreason"
)

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

type fixture struct {
	plan    []request
	delay   time.Duration
	server  *httptest.Server
	secure  *httptest.Server
	ca      *x509.CertPool
	mu      sync.Mutex
	service map[int]float64
	targets map[string]int
}

func newFixture(plan []request, delay time.Duration) *fixture {
	f := &fixture{plan: plan, delay: delay, service: map[int]float64{}, targets: map[string]int{}}
	for i, row := range plan {
		f.targets[row.Target] = i
	}
	f.server = httptest.NewServer(http.HandlerFunc(f.serve))
	return f
}

func (f *fixture) serve(w http.ResponseWriter, r *http.Request) {
	t := time.Now()
	target, _, _ := strings.Cut(r.URL.RequestURI(), "format=events")
	i, known := f.targets[strings.TrimRight(target, "?&")]
	if !known {
		http.NotFound(w, r)
		return
	}
	row := f.plan[i]
	if r.Method == http.MethodPost {
		body, e := io.ReadAll(io.LimitReader(r.Body, 65537))
		if e != nil || string(body) != row.Post {
			http.Error(w, "request mismatch", http.StatusBadRequest)
			return
		}
	}
	if f.delay > 0 {
		timer := time.NewTimer(f.delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-r.Context().Done():
			return
		}
	}
	if r.URL.Query().Get("format") == "events" {
		w.Header().Set("Content-Type", "text/event-stream")
		events := frames(i, row)
		for _, frame := range events[:len(events)-1] {
			_, _ = io.WriteString(w, frame)
			w.(http.Flusher).Flush()
		}
		f.mu.Lock()
		f.service[i] = ms(time.Since(t))
		f.mu.Unlock()
		_, _ = io.WriteString(w, events[len(events)-1])
		return
	}
	w.Header().Set("Content-Type", row.Kind)
	// Record application work before writing. Client latency also includes body transfer.
	f.mu.Lock()
	f.service[i] = ms(time.Since(t))
	f.mu.Unlock()
	_, _ = io.WriteString(w, row.Body)
}

type sample struct {
	receiptKey       string
	latency, service float64
	hash             string
	err              error
	first            float64
	events           []float64
}
type cell struct {
	WarmupCount, WarmupPairs                                       int
	WarmupSHA                                                      string
	warmupKeys                                                     []string
	ReceiptTailMS                                                  float64
	LoadBefore, LoadAfter                                          string
	receiptKeys                                                    []string
	IntentCount, OutcomeCount                                      int
	Round                                                          int
	Binary, Transport, Condition, Receipts, ConfigSHA, ResponseSHA string
	Count, Errors, PeakRSSKiB                                      int
	StartMS, RPS, CPUmsPerRequest                                  float64
	LatencyMS, UpstreamMS, AddedMS, FirstEventMS, EventDelayMS     distribution
}

func (f *fixture) issue(ctx context.Context, client *http.Client, proxyAddr, transport string, i int) sample {
	row := f.plan[i]
	_, port, _ := net.SplitHostPort(f.server.Listener.Addr().String())
	target := "http://" + net.JoinHostPort(row.Host, port) + row.Target
	if transport == "sse" {
		separator := "?"
		if strings.Contains(row.Target, "?") {
			separator = "&"
		}
		target += separator + "format=events"
	}
	if transport == "connect" {
		_, port, _ = net.SplitHostPort(f.secure.Listener.Addr().String())
		target = "https://" + net.JoinHostPort(row.Host, port) + row.Target
	}
	method := http.MethodGet
	var payload io.Reader
	if transport == "post" {
		method = http.MethodPost
		payload = strings.NewReader(row.Post)
	}
	if transport == "fetch" {
		target = "http://" + proxyAddr + "/fetch?url=" + url.QueryEscape(target)
	}
	var tunnel atomic.Value
	if transport == "connect" {
		ctx = context.WithValue(ctx, tunnelKey{}, &tunnel)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, payload)
	if err != nil {
		return sample{err: err}
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	t := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return sample{err: err}
	}
	defer func() { _ = resp.Body.Close() }()
	var result sample
	var body []byte
	if transport == "sse" && resp.StatusCode == http.StatusOK {
		body, result, err = readEvents(resp.Body, t, frames(i, row))
	} else {
		body, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	}

	elapsed := ms(time.Since(t))
	if err != nil {
		return sample{err: err}
	}
	if resp.StatusCode != http.StatusOK {
		return sample{err: fmt.Errorf("%s returned %d: %.160s", transport, resp.StatusCode, body)}
	}
	if transport != "fetch" && transport != "sse" && !bytes.Equal(body, []byte(row.Body)) {
		return sample{err: errors.New("response body mismatch")}
	}
	if transport == "fetch" {
		var reply struct {
			StatusCode     int `json:"status_code"`
			Blocked        bool
			Error, Content string
		}
		if json.Unmarshal(body, &reply) != nil || reply.StatusCode != http.StatusOK || reply.Blocked || reply.Error != "" || reply.Content == "" {
			return sample{err: fmt.Errorf("invalid fetch response %.180s", body)}
		}
	}
	f.mu.Lock()
	service, ok := f.service[i]
	delete(f.service, i)
	f.mu.Unlock()
	if !ok {
		return sample{err: errors.New("upstream request missing")}
	}
	result.latency = elapsed
	result.service = service
	result.receiptKey = resp.Header.Get(blockreason.HeaderRecordedReceipt)
	if transport == "connect" {
		result.receiptKey, _ = tunnel.Load().(string)
	}
	result.hash = digest(append([]byte(strconv.Itoa(resp.StatusCode)+"\n"), body...))
	return result
}

func measure(ctx context.Context, p *child, f *fixture, c cell, offset, workers int, hz float64) (cell, error) {
	issue := func(i int) sample { return p.mcp.issue(ctx, i, f.plan[i]) }
	if p.mcp == nil {
		proxyURL := &url.URL{Scheme: "http", Host: p.addr}
		tr := &http.Transport{Proxy: http.ProxyURL(proxyURL), MaxIdleConnsPerHost: workers}
		if c.Transport == "connect" {
			tr.DisableKeepAlives = true
			tr.OnProxyConnectResponse = func(ctx context.Context, _ *url.URL, _ *http.Request, r *http.Response) error {
				if v, ok := ctx.Value(tunnelKey{}).(*atomic.Value); ok {
					v.Store(r.Header.Get(blockreason.HeaderRecordedReceipt))
				}
				return nil
			}
			tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: f.ca}
		}
		if c.Transport == "fetch" {
			tr.Proxy = nil
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 2 * time.Minute}
		issue = func(i int) sample { return f.issue(ctx, client, p.addr, c.Transport, i) }
	}
	batch := func(row cell, start int) (cell, error) {
		var settle func() error
		if p.tail != nil {
			want := start + row.Count
			switch row.Transport {
			case "connect":
				want *= 2
			case "mcp":
				want += 2
				if start > 0 {
					want += 2
				}
			}
			settle = func() error { return p.tail.wait(ctx, want) }
		}
		return collect(row, p.cmd.Process.Pid, workers, hz, settle, func(i int) sample { return issue(start + i) })
	}
	if c.WarmupCount > 0 {
		warm := c
		warm.Count = c.WarmupCount
		warm, err := batch(warm, offset)
		if err != nil {
			return c, fmt.Errorf("warmup: %w", err)
		}
		c.warmupKeys = warm.receiptKeys
		c.WarmupSHA = warm.ResponseSHA
		offset += warm.Count
	}
	return batch(c, offset)
}

func collect(c cell, pid, workers int, hz float64, settle func() error, issue func(int) sample) (cell, error) {
	c.LoadBefore = load()
	before, _, err := proc(pid)
	if err != nil {
		return c, err
	}
	samples := make([]sample, c.Count)
	jobs := make(chan int)
	var wg sync.WaitGroup
	t := time.Now()
	for range workers {
		wg.Go(func() {
			for i := range jobs {
				samples[i] = issue(i)
			}
		})
	}
	for i := range samples {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	elapsed := time.Since(t)
	lat, svc, added, first, events := []float64{}, []float64{}, []float64{}, []float64{}, []float64{}
	h := sha256.New()
	var failure error
	for _, s := range samples {
		if s.err != nil {
			c.Errors++
			if failure == nil {
				failure = s.err
			}
			continue
		}
		if c.Receipts == "required" {
			c.receiptKeys = append(c.receiptKeys, s.receiptKey)
		}
		_, _ = io.WriteString(h, s.hash)
		lat = append(lat, s.latency)
		svc = append(svc, s.service)
		added = append(added, s.latency-s.service)
		if s.first > 0 {
			first = append(first, s.first)
			events = append(events, s.events...)
		}
	}
	if failure == nil && settle != nil {
		tailStart := time.Now()
		failure = settle()
		c.ReceiptTailMS = ms(time.Since(tailStart))
	}
	after, rss, err := proc(pid)
	if err != nil {
		return c, errors.Join(err, failure)
	}
	c.LoadAfter = load()
	c.LatencyMS, c.UpstreamMS, c.AddedMS = quantiles(lat), quantiles(svc), quantiles(added)
	c.FirstEventMS, c.EventDelayMS = quantiles(first), quantiles(events)
	c.PeakRSSKiB = rss
	c.CPUmsPerRequest = (after - before) * 1000 / hz / float64(c.Count)
	c.RPS = float64(c.Count-c.Errors) / elapsed.Seconds()
	c.ResponseSHA = fmt.Sprintf("%x", h.Sum(nil))
	return c, failure
}

func frames(i int, row request) []string {
	// Four complete UTF-8 events, numbered even when the payload is empty.
	var frames []string
	for n := range 4 {
		start, end := len(row.Body)*n/4, len(row.Body)*(n+1)/4
		frames = append(frames, fmt.Sprintf("id: %d.%d\ndata: %s\n\n", i, n, row.Body[start:end]))
	}
	return frames
}

func readEvents(r io.Reader, start time.Time, want []string) ([]byte, sample, error) {
	var result sample
	br := bufio.NewReader(io.LimitReader(r, 1<<20))
	var all, frame strings.Builder
	previous := start
	for _, expected := range want {
		frame.Reset()
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return nil, result, err
			}
			frame.WriteString(line)
			if line == "\n" {
				break
			}
		}
		now := time.Now()
		if result.first == 0 {
			result.first = ms(now.Sub(start))
		} else {
			result.events = append(result.events, ms(now.Sub(previous)))
		}
		previous = now
		if frame.String() != expected {
			return nil, result, errors.New("SSE event bytes or order differ")
		}
		all.WriteString(frame.String())
	}
	if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
		return nil, result, errors.New("SSE trailing bytes or missing EOF")
	}
	return []byte(all.String()), result, nil
}

type tunnelKey struct{}
