// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	encodingbinary "encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
)

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}
type contentItem struct {
	Type string `json:"type"`
	Text string `json:"text"`
}
type toolResult struct {
	Content []contentItem `json:"content"`
}
type rpcResponse struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id"`
	Result  any    `json:"result"`
}

func toolReply(id int, text string) rpcResponse {
	return rpcResponse{"2.0", id, toolResult{[]contentItem{{"text", text}}}}
}

func serveMCP(args []string) error {
	if len(args) != 3 {
		return errors.New("server arguments")
	}
	b, err := os.ReadFile(filepath.Clean(args[0]))
	if err != nil {
		return err
	}
	var plan []request
	if err = json.Unmarshal(b, &plan); err != nil {
		return err
	}
	times, err := os.OpenFile(filepath.Clean(args[1]), os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = times.Close() }()
	delay, err := time.ParseDuration(args[2])
	if err != nil {
		return err
	}
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(nil, 1<<20)
	out := json.NewEncoder(os.Stdout)
	for sc.Scan() {
		start := time.Now()
		var req rpcRequest
		if err = json.Unmarshal(sc.Bytes(), &req); err != nil {
			return err
		}
		var result any
		switch req.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": "2025-03-26", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]string{"name": "garden", "version": "1"}}
		case "notifications/initialized":
			continue
		case "tools/list":
			tools := make([]any, len(plan))
			for i := range plan {
				tools[i] = map[string]any{"name": toolName(i), "description": "Read garden notes.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"note": map[string]string{"type": "string"}}}}
			}
			result = map[string]any{"tools": tools}
		case "tools/call":
			i := req.ID - 1
			if i < 0 || i >= len(plan) {
				return errors.New("unexpected request ID")
			}
			var body struct {
				Params struct {
					Name      string
					Arguments struct{ Note string }
				}
			}
			if err = json.Unmarshal(sc.Bytes(), &body); err != nil {
				return err
			}
			if body.Params.Name != toolName(i) || body.Params.Arguments.Note != plan[i].Post {
				return errors.New("tool request differs from plan")
			}
			if delay > 0 {
				<-time.After(delay)
			}
			reply, err := json.Marshal(toolReply(req.ID, plan[i].Body))
			if err != nil {
				return err
			}
			var raw [8]byte
			encodingbinary.LittleEndian.PutUint64(raw[:], math.Float64bits(ms(time.Since(start))))
			if _, err = times.WriteAt(raw[:], int64(i)*8); err != nil {
				return err
			}
			if _, err = os.Stdout.Write(append(reply, '\n')); err != nil {
				return err
			}
			continue
		default:
			return fmt.Errorf("unknown method %q", req.Method)
		}
		if err = out.Encode(rpcResponse{"2.0", req.ID, result}); err != nil {
			return err
		}
	}
	return sc.Err()
}

type mcpClient struct {
	in      io.WriteCloser
	times   *os.File
	out     chan struct{} // closed when replies end
	failed  error         // why they ended; read after out closes
	waiting sync.Map
	write   sync.Mutex
}

func (m *mcpClient) receive(r io.Reader) {
	defer close(m.out)
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, transport.MaxLineSize)
	for sc.Scan() {
		var resp struct{ ID int }
		if m.failed = json.Unmarshal(sc.Bytes(), &resp); m.failed != nil {
			return
		}
		ch, ok := m.waiting.Load(resp.ID)
		if !ok {
			m.failed = fmt.Errorf("unexpected reply ID %d", resp.ID)
			return
		}
		ch.(chan []byte) <- append([]byte(nil), sc.Bytes()...)
	}
	if m.failed = sc.Err(); m.failed == nil {
		m.failed = io.ErrUnexpectedEOF
	}
}

func (m *mcpClient) call(ctx context.Context, req rpcRequest) ([]byte, error) {
	wire, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	ch := make(chan []byte, 1)
	m.waiting.Store(req.ID, ch)
	defer m.waiting.Delete(req.ID)
	m.write.Lock()
	// A proxy that stops reading fills the pipe. Closing it ends this write
	// at the deadline and fails the callers queued behind it.
	stop := context.AfterFunc(ctx, func() { _ = m.in.Close() })
	_, err = m.in.Write(append(wire, '\n'))
	stop()
	m.write.Unlock()
	if err != nil {
		return nil, errors.Join(err, ctx.Err())
	}
	if req.ID == 0 {
		return nil, nil
	}
	select {
	case b := <-ch:
		return b, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-m.out:
		return nil, m.failed
	}
}

func (x instance) startMCP(ctx context.Context, f *fixture) (*child, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(x.dir, "plan.json")
	if err = writeJSON(path, f.plan); err != nil {
		return nil, err
	}
	times, err := os.OpenFile(filepath.Join(x.dir, "service.ms"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	cmd := x.command(ctx, "mcp", "proxy", "--config", "config.yaml", "--", self, "serve-mcp", path, times.Name(), f.delay.String())
	p := &child{cmd: cmd, done: make(chan struct{})}
	m := &mcpClient{times: times, out: make(chan struct{})}
	p.mcp = m
	log, err := os.OpenFile(filepath.Join(x.dir, "proxy.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		_ = times.Close()
		return nil, err
	}
	defer func() { _ = log.Close() }()
	cmd.Stderr = log
	m.in, err = cmd.StdinPipe()
	if err != nil {
		_ = times.Close()
		return nil, err
	}
	r, err := cmd.StdoutPipe()
	if err != nil {
		_ = times.Close()
		_ = m.in.Close()
		return nil, err
	}
	t := time.Now()
	if err = cmd.Start(); err != nil {
		_ = times.Close()
		_ = m.in.Close()
		_ = r.Close()
		return nil, err
	}
	go m.receive(r)
	go func() { p.err = cmd.Wait(); close(p.done) }()
	ready, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for _, req := range []rpcRequest{
		{"2.0", -2, "initialize", map[string]any{"protocolVersion": "2025-03-26", "capabilities": map[string]any{}, "clientInfo": map[string]string{"name": "bench", "version": "1"}}},
		{"2.0", 0, "notifications/initialized", nil},
		{"2.0", -1, "tools/list", map[string]any{}},
	} {
		b, e := m.call(ready, req)
		if e == nil && req.ID != 0 {
			var reply struct{ Result json.RawMessage }
			if json.Unmarshal(b, &reply) != nil || len(reply.Result) == 0 {
				e = fmt.Errorf("unexpected setup reply %.200s", b)
			}
		}
		if e != nil {
			_ = p.stop()
			return nil, e
		}
	}
	p.startup = ms(time.Since(t))
	return p, nil
}

func (m *mcpClient) issue(ctx context.Context, i int, row request) sample {
	bounded, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	req := rpcRequest{"2.0", i + 1, "tools/call", map[string]any{"name": toolName(i), "arguments": map[string]string{"note": row.Post}}}
	start := time.Now()
	b, err := m.call(bounded, req)
	latency := ms(time.Since(start))
	if err != nil {
		return sample{err: err}
	}
	var resp struct {
		ID     int
		Result toolResult
		Error  json.RawMessage
	}
	if json.Unmarshal(b, &resp) != nil || resp.ID != i+1 || len(resp.Error) > 0 || len(resp.Result.Content) != 1 || resp.Result.Content[0] != (contentItem{"text", row.Body}) {
		return sample{err: fmt.Errorf("unexpected tool response %s: %.160s", strconv.Itoa(i), b)}
	}
	var raw [8]byte
	if _, err = m.times.ReadAt(raw[:], int64(i)*8); err != nil {
		return sample{err: err}
	}
	return sample{receiptKey: toolName(i), latency: latency, service: math.Float64frombits(encodingbinary.LittleEndian.Uint64(raw[:])), hash: digest(b)}
}

func toolName(i int) string { return "garden_note_" + strconv.Itoa(i) }
