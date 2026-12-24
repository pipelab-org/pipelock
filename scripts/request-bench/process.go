// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

type instance struct {
	dir, bin, configSHA string
	env                 []string
}

func (x instance) command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "pipelock")
	cmd.Err = nil
	cmd.Path = x.bin
	cmd.Args = append([]string{x.bin}, args...)
	cmd.Dir = x.dir
	cmd.Env = x.env
	cmd.WaitDelay = time.Second
	return cmd
}

func (x instance) run(ctx context.Context, args ...string) error {
	b, err := x.command(ctx, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %.2000s", args[0], err, b)
	}
	return nil
}

// Preserve routing settings without importing unrelated host state.
func childEnvironment(host []string) []string {
	var env []string
	for _, entry := range host {
		name, _, ok := strings.Cut(entry, "=")
		if ok && (name == "PATH" || name == "TZ" || strings.HasSuffix(strings.ToUpper(name), "_PROXY") || name == "GOPROXY") {
			env = append(env, entry)
		}
	}
	return env
}

func prepare(ctx context.Context, dir, bin string, required bool, plan []request) (instance, error) {
	x := instance{dir: dir, bin: bin}
	if err := os.Mkdir(dir, 0o750); err != nil {
		return x, err
	}
	x.env = childEnvironment(os.Environ())
	x.env = append(x.env, "GOMAXPROCS=2")
	for _, key := range strings.Fields("HOME TMPDIR XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR XDG_STATE_HOME XDG_DATA_DIRS XDG_CONFIG_DIRS") {
		path := filepath.Join(dir, key)
		if err := os.Mkdir(path, 0o700); err != nil {
			return x, err
		}
		x.env = append(x.env, key+"="+path)
	}
	for _, name := range []string{"scan", "rules"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0o750); err != nil {
			return x, err
		}
	}
	cfg := filepath.Join(dir, "config.yaml")
	if err := x.run(ctx, "init", "--output", cfg, "--home", filepath.Join(dir, "HOME"), "--scan-home", filepath.Join(dir, "scan"), "--skip-canary", "--no-auditor", "--json"); err != nil {
		return x, err
	}
	data, err := os.ReadFile(filepath.Clean(cfg))
	if err != nil {
		return x, err
	}

	// Top-level settings also include scalars. Decode sections independently.
	var root map[string]any
	if err = yaml.Unmarshal(data, &root); err != nil {
		return x, err
	}
	m := map[string]map[string]any{}
	for _, k := range strings.Fields("fetch_proxy ssrf dns flight_recorder rules dashboard_snapshot") {
		s, ok := root[k].(map[string]any)
		if !ok {
			s = map[string]any{}
			root[k] = s
		}
		m[k] = s
	}
	hosts := map[string][]string{}
	for _, r := range plan {
		hosts[r.Host] = []string{"127.0.0.1"}
	}
	m["dns"]["host_overrides"] = hosts
	m["ssrf"]["ip_allowlist"] = []string{"127.0.0.1/32"}
	monitoring, ok := m["fetch_proxy"]["monitoring"].(map[string]any)
	if !ok {
		return x, errors.New("missing fetch monitoring config")
	}
	monitoring["max_requests_per_minute"] = 1000000
	m["flight_recorder"]["enabled"] = required
	m["flight_recorder"]["require_receipts"] = required
	m["flight_recorder"]["receipt_chains"] = 1
	m["rules"]["rules_dir"] = filepath.Join(dir, "rules")
	m["dashboard_snapshot"]["path"] = filepath.Join(dir, "snapshot.json")
	for _, val := range root {
		if section, ok := val.(map[string]any); ok {
			if _, ok = section["quarantine_dir"]; ok {
				section["quarantine_dir"] = filepath.Join(dir, "TMPDIR", "quarantine")
			}
		}
	}
	data, err = yaml.Marshal(root)
	if err != nil {
		return x, err
	}
	x.configSHA = digest(data)
	return x, os.WriteFile(cfg, data, 0o600)
}

type child struct {
	tail    *tailObserver
	mcp     *mcpClient
	cmd     *exec.Cmd
	done    chan struct{}
	err     error
	addr    string
	startup float64
}

var addresses atomic.Uint32

// freeAddress returns an address for one proxy to listen on. The proxy binds it
// after this listener closes, and port 0 isn't a valid setting, so proxies
// starting together on one IP could be given the same port. Linux answers on
// all of 127.0.0.0/8, so each proxy in this process gets its own IP.
func freeAddress(ctx context.Context) (addr string, err error) {
	n := addresses.Add(1)
	ip := netip.AddrFrom4([4]byte{127, byte(os.Getpid() & 0x7f), byte(n >> 8 & 0xff), byte(n & 0xff)})
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", netip.AddrPortFrom(ip, 0).String())
	if err == nil {
		addr, err = ln.Addr().String(), ln.Close()
	}
	return addr, err
}

func (x instance) start(ctx context.Context) (*child, error) {
	addr, err := freeAddress(ctx)
	if err != nil {
		return nil, err
	}
	cmd := x.command(ctx, "run", "--config", "config.yaml", "--home", filepath.Join(x.dir, "HOME"), "--listen", addr)
	log, err := os.OpenFile(filepath.Join(x.dir, "proxy.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	defer func() { _ = log.Close() }()
	cmd.Stdout, cmd.Stderr = log, log
	p := &child{cmd: cmd, done: make(chan struct{}), addr: addr}
	t := time.Now()
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	go func() { p.err = cmd.Wait(); close(p.done) }()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for time.Since(t) < 10*time.Second {
		select {
		case <-p.done:
			return nil, fmt.Errorf("proxy exited during startup (see %s): %w", log.Name(), errors.Join(errors.New("readiness failed"), p.err))
		case <-ticker.C:
		}
		conn, e := (&net.Dialer{Timeout: 50 * time.Millisecond}).DialContext(ctx, "tcp4", addr)
		if e == nil {
			_ = conn.Close()
			p.startup = ms(time.Since(t))
			return p, nil
		}
	}
	_ = p.stop()
	return nil, errors.New("proxy readiness timeout")
}

func (p *child) stop() error {
	if p.mcp != nil {
		defer func() { _ = p.mcp.times.Close() }()
		_ = p.mcp.in.Close()
	} else {
		_ = p.cmd.Process.Signal(syscall.SIGTERM)
	}
	select {
	case <-p.done:
		return p.err
	case <-time.After(time.Minute):
		_ = p.cmd.Process.Kill()
		<-p.done
		return errors.New("proxy shutdown timed out")
	}
}

func proc(pid int) (float64, int, error) {
	root := fmt.Sprintf("/proc/%d/", pid)
	// Process CPU includes all proxy threads.
	stat, err := os.ReadFile(filepath.Clean(root + "stat"))
	if err != nil {
		return 0, 0, err
	}
	fields := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
	if len(fields) < 13 {
		return 0, 0, errors.New("short proc stat")
	}
	u, err := strconv.ParseFloat(fields[11], 64)
	if err != nil {
		return 0, 0, err
	}
	s, err := strconv.ParseFloat(fields[12], 64)
	if err != nil {
		return 0, 0, err
	}
	status, err := os.ReadFile(filepath.Clean(root + "status"))
	if err != nil {
		return 0, 0, err
	}
	for line := range strings.SplitSeq(string(status), "\n") {
		if strings.HasPrefix(line, "VmHWM:") {
			rss, e := strconv.Atoi(strings.Fields(line)[1])
			return u + s, rss, e
		}
	}
	return 0, 0, errors.New("missing VmHWM")
}

func (x instance) verify(ctx context.Context, transport string, generations int, rows []cell) error {
	dir := filepath.Join(x.dir, "recorder")
	if err := x.run(ctx, "verify-receipt", "--chain", dir, "--whole-recorder", "--require-seal", "--key", filepath.Join(x.dir, "keys", "flight-recorder-signing.key.pub")); err != nil {
		return err
	}
	expected := map[string]bool{}
	for _, c := range rows {
		for _, key := range slices.Concat(c.warmupKeys, c.receiptKeys) {
			if key == "" || expected[key] {
				return fmt.Errorf("%s: missing or duplicate receipt key %q", c.Condition, key)
			}
			expected[key] = true
		}
	}
	pairs := map[string][2]int{}
	classes := map[string]string{}
	keys := map[string]string{}
	tunnelRequests := map[string]string{}
	intercepted := map[string]string{}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	err = fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() || !strings.HasPrefix(d.Name(), "evidence-") || !strings.HasSuffix(d.Name(), ".jsonl") {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("expected regular receipt file %q", path)
		}
		f, e := root.Open(path)
		if e != nil {
			return e
		}
		defer func() { _ = f.Close() }()
		scanner := bufio.NewScanner(f)
		scanner.Buffer(nil, 8<<20)
		for scanner.Scan() {
			var row struct {
				Type   string
				Detail struct {
					Record struct {
						ID                                 string `json:"action_id"`
						Phase                              string `json:"decision_phase"`
						RequestID                          string `json:"request_id"`
						Verdict, Transport, Target, Method string
						Control                            json.RawMessage `json:"session_control"`
					} `json:"action_record"`
				}
			}
			if e = json.Unmarshal(scanner.Bytes(), &row); e != nil {
				return e
			}
			r := row.Detail.Record
			if row.Type != "action_receipt" || len(r.Control) > 0 || r.Phase == "" {
				continue
			}
			if r.ID == "" || r.Verdict != "allow" {
				return fmt.Errorf("unexpected receipt phase=%q verdict=%q", r.Phase, r.Verdict)
			}
			class := "workload"
			switch {
			case transport == "connect" && r.Transport == "connect" && r.Method == http.MethodConnect:
				class = "tunnel"
				if !expected[r.ID] || r.RequestID == "" {
					return errors.New("unplanned CONNECT receipt")
				}
				if prior, ok := tunnelRequests[r.RequestID]; ok && prior != r.ID {
					return errors.New("duplicate tunnel request ID")
				}
				tunnelRequests[r.RequestID] = r.ID
			case transport == "connect":
				if r.Transport != "intercept" || r.Method != http.MethodGet || r.RequestID == "" {
					return errors.New("unexpected inner TLS receipt")
				}
				if prior, ok := intercepted[r.RequestID]; ok && prior != r.ID {
					return errors.New("tunnel has multiple inner actions")
				}
				intercepted[r.RequestID] = r.ID
			case transport == "mcp" && (r.Target == "initialize" || r.Target == "tools/list"):
				class = r.Target
			default:
				key := r.ID
				if transport == "mcp" {
					key = r.Target
				}
				if !expected[key] {
					return fmt.Errorf("unplanned signed workload key %q", key)
				}
				if prior, ok := keys[key]; ok && prior != r.ID {
					return errors.New("request has two signed action IDs")
				}
				keys[key] = r.ID
			}
			if existing, ok := classes[r.ID]; ok && existing != class {
				return errors.New("action ID joins different receipt classes")
			}
			classes[r.ID] = class
			pair := pairs[r.ID]
			switch r.Phase {
			case "intent":
				pair[0]++
			case "outcome":
				pair[1]++
			default:
				return errors.New("unknown receipt phase")
			}
			pairs[r.ID] = pair
		}
		return scanner.Err()
	})
	if err != nil {
		return err
	}
	for reqID, id := range tunnelRequests {
		inner, ok := intercepted[reqID]
		if !ok {
			return errors.New("missing inner HTTPS action")
		}
		keys[id] = inner
	}
	counts := map[string]int{}
	for id, pair := range pairs {
		if pair != [2]int{1, 1} {
			return fmt.Errorf("invalid intent/outcome counts %v", pair)
		}
		counts[classes[id]]++
	}
	if counts["workload"] != len(expected) || len(keys) != len(expected) {
		return fmt.Errorf("verified %d workload pairs, want %d", counts["workload"], len(expected))
	}
	if transport == "mcp" && (counts["initialize"] != generations || counts["tools/list"] != generations) {
		return fmt.Errorf("unexpected handshake counts %v", counts)
	}
	if transport == "connect" && counts["tunnel"] < generations {
		return errors.New("missing tunnel pair")
	}
	return nil
}
