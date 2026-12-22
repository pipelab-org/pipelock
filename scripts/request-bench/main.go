// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

type binary struct {
	Name, Path, SHA, GoVersion string
	pinned                     string
}
type binaries []binary

func (b *binaries) String() string { return fmt.Sprint([]binary(*b)) }
func (b *binaries) Set(v string) error {
	name, path, ok := strings.Cut(v, "=")
	if !ok || name == "" || strings.Trim(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != "" {
		return errors.New("expected label=path")
	}
	for _, old := range *b {
		if old.Name == name {
			return errors.New("duplicate label")
		}
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	*b = append(*b, binary{Name: name, Path: abs})
	return nil
}

// Copy the actual executable bytes once, before any timing. Replacing a
// source file during a long matrix cannot change the code of later rounds.
func (b *binary) pin(root string) error {
	src, err := os.Open(filepath.Clean(b.Path))
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()
	b.pinned = filepath.Join(root, "binary-"+b.Name)
	mode, err := src.Stat()
	if err != nil {
		return err
	}
	dst, err := os.OpenFile(b.pinned, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(h, dst), src)
	if err = errors.Join(copyErr, dst.Chmod(mode.Mode().Perm()), dst.Close()); err != nil {
		return err
	}
	b.SHA = fmt.Sprintf("%x", h.Sum(nil))
	info, err := buildinfo.ReadFile(b.pinned)
	if err != nil {
		return err
	}
	b.GoVersion = info.GoVersion
	return nil
}

type report struct {
	Binaries                                         binaries
	PlanSHA, GoVersion, CPU, LoadBefore, LoadAfter   string
	ProxyGOMAXPROCS, Rounds, Requests, RepeatPercent int
	Targets                                          string
	Seed                                             uint64
	Delay                                            time.Duration
	Cells                                            []cell
	Failure                                          string
}

func load() string { b, _ := os.ReadFile("/proc/loadavg"); return strings.TrimSpace(string(b)) }
func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

func execute(args []string) (err error) {
	var bins binaries
	flags := flag.NewFlagSet("request-bench", flag.ContinueOnError)
	flags.Var(&bins, "binary", "label=path (repeat)")
	out := flags.String("out", "", "new output directory")
	rounds := flags.Int("rounds", 4, "paired rounds")
	n := flags.Int("requests", 64, "requests per warm condition")
	seed := flags.Uint64("seed", 42, "plan seed")
	repeat := flags.Int("repeat", 70, "percent using shared host")
	targets := flags.String("targets", "plain", "request paths: plain, or mixed for queries, escapes and identifiers")
	delay := flags.Duration("upstream-delay", 0, "delay before response")
	trans := flags.String("transports", "get,post,sse,fetch,connect,mcp", "comma-separated transports")
	modes := flags.String("receipts", "off,required", "comma-separated receipt modes")
	lockPath := flags.String("lock", "", "advisory lock file, acquired for each binary, transport and receipt mode")
	if err = flags.Parse(args); err != nil {
		return err
	}
	for _, m := range strings.Split(*modes, ",") {
		if m != "off" && m != "required" {
			return errors.New("unknown receipt mode")
		}
	}
	if len(bins) < 2 || *out == "" || *rounds < 1 || *n < 1 || *n > 100000 || *repeat < 0 || *repeat > 100 || *delay < 0 || *targets != "plain" && *targets != "mixed" {
		return errors.New("invalid arguments")
	}
	root, err := filepath.Abs(*out)
	if err != nil {
		return err
	}
	transports := strings.Split(*trans, ",")
	for _, tr := range transports {
		if !slices.Contains([]string{"get", "post", "fetch", "sse", "connect", "mcp"}, tr) {
			return fmt.Errorf("unknown transport %q", tr)
		}
	}
	if err = os.Mkdir(root, 0o750); err != nil {
		return err
	}
	for i := range bins {
		if err = bins[i].pin(root); err != nil {
			return err
		}
	}
	ctx := context.Background()
	ticks, err := exec.CommandContext(ctx, "getconf", "CLK_TCK").Output()
	if err != nil {
		return err
	}
	hz, err := strconv.ParseFloat(strings.TrimSpace(string(ticks)), 64)
	if err != nil || hz <= 0 {
		return errors.New("invalid clock tick rate")
	}
	plan := makePlan(*seed, planLength(*n), *repeat, *targets)
	raw, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	r := report{Binaries: bins, GoVersion: runtime.Version(), PlanSHA: digest(raw), LoadBefore: load(), ProxyGOMAXPROCS: 2, Requests: *n, Rounds: *rounds, RepeatPercent: *repeat, Targets: *targets, Seed: *seed, Delay: *delay}
	cpu, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return err
	}
	for line := range strings.SplitSeq(string(cpu), "\n") {
		if strings.HasPrefix(line, "model name") {
			_, r.CPU, _ = strings.Cut(line, ": ")
			break
		}
	}
	defer func() {
		r.LoadAfter = load()
		if err != nil {
			r.Failure = err.Error()
		}
		err = errors.Join(err, writeJSON(filepath.Join(root, "results.json"), r))
	}()
	f := newFixture(plan, *delay)
	defer f.server.Close()
	if slices.Contains(transports, "connect") {
		if err = f.startTLS(root); err != nil {
			return err
		}
		defer f.secure.Close()
	}
	refs := map[string]string{}
	for round := range *rounds {
		order := slices.Clone(bins)
		if round%2 == 1 {
			slices.Reverse(order)
		}
		for _, tr := range transports {
			for _, mode := range strings.Split(*modes, ",") {
				for _, b := range order {
					dir := filepath.Join(root, fmt.Sprintf("%03d-%s-%s-%s", round+1, b.Name, tr, mode))
					x, e := prepare(ctx, dir, b.pinned, mode == "required", plan)
					if e != nil {
						return e
					}
					if tr == "connect" {
						if e = x.configureTLS(ctx, f); e != nil {
							return e
						}
					}
					c := cell{Round: round + 1, Binary: b.Name, ConfigSHA: x.configSHA, Receipts: mode, Transport: tr}
					cells, e := lockedSequence(ctx, *lockPath, func(timed context.Context) ([]cell, error) { return sequence(timed, x, f, c, *n, hz) })
					r.Cells = append(r.Cells, cells...)
					if e != nil {
						return fmt.Errorf("%s: %w", dir, e)
					}
					for _, row := range cells {
						k := row.Transport + "/" + row.Receipts + "/" + row.Condition
						if ref, ok := refs[k]; ok && ref != row.ResponseSHA+row.WarmupSHA {
							return fmt.Errorf("%s: response digest differs", k)
						}
						refs[k] = row.ResponseSHA + row.WarmupSHA
					}
				}
			}
		}
	}
	return summary(root, r)
}

func sequence(ctx context.Context, x instance, f *fixture, c cell, n int, hz float64) (rows []cell, err error) {
	offset := 0
	var tail *tailObserver
	if c.Receipts == "required" {
		tail = &tailObserver{dir: filepath.Join(x.dir, "recorder"), offsets: map[string]int64{}}
	}
	for gen := range 2 {
		var p *child
		var e error
		if c.Transport == "mcp" {
			p, e = x.startMCP(ctx, f)
		} else {
			p, e = x.start(ctx)
		}
		if e != nil {
			return rows, e
		}
		p.tail = tail
		runErr := func() error {
			cond := "cold"
			if gen == 1 {
				cond = "restart"
			}
			c.Condition, c.Count, c.StartMS = cond, 1, p.startup
			row, e := measure(ctx, p, f, c, offset, 1, hz)
			rows = append(rows, row)
			if e != nil {
				return e
			}
			offset++
			if gen == 0 {
				return nil
			}
			for _, workers := range warmConcurrency {
				c.Condition = fmt.Sprintf("warm-%d", workers)
				c.Count = n
				c.WarmupCount = workers
				c.StartMS = 0
				row, e = measure(ctx, p, f, c, offset, workers, hz)
				rows = append(rows, row)
				if e != nil {
					return e
				}
				offset += n + workers
			}
			return nil
		}()
		if e = errors.Join(runErr, p.stop()); e != nil {
			return rows, e
		}
		if c.Receipts == "required" {
			if e = x.verify(ctx, c.Transport, gen+1, rows); e != nil {
				return rows, e
			}
			for i := range rows {
				rows[i].IntentCount = len(rows[i].receiptKeys)
				rows[i].OutcomeCount = rows[i].IntentCount
				rows[i].WarmupPairs = len(rows[i].warmupKeys)
			}
		}
	}
	return rows, nil
}

func summary(root string, r report) error {
	var s strings.Builder
	s.WriteString("| Candidate | Transport | Receipts | Condition | p50 latency ratio | Min | Max | Direction |\n|---|---|---|---|---:|---:|---:|---|\n")
	type key struct {
		round                 int
		transport, mode, cond string
	}
	base := map[key]float64{}
	for _, c := range r.Cells {
		if c.Binary == r.Binaries[0].Name {
			base[key{c.Round, c.Transport, c.Receipts, c.Condition}] = c.LatencyMS.P50
		}
	}
	groups := map[string][]float64{}
	var keys []string
	for _, c := range r.Cells {
		if c.Binary == r.Binaries[0].Name {
			continue
		}
		k := strings.Join([]string{c.Binary, c.Transport, c.Receipts, c.Condition}, " | ")
		if groups[k] == nil {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], c.LatencyMS.P50/base[key{c.Round, c.Transport, c.Receipts, c.Condition}])
	}
	for _, k := range keys {
		v := ratios(groups[k])
		_, _ = fmt.Fprintf(&s, "| %s | %.3f | %.3f | %.3f | %s |\n", k, v.Median, v.Min, v.Max, v.Direction)
	}
	return os.WriteFile(filepath.Join(root, "summary.md"), []byte(s.String()), 0o600)
}

func main() {
	var err error
	if len(os.Args) > 1 && os.Args[1] == "serve-mcp" {
		err = serveMCP(os.Args[2:])
	} else {
		err = execute(os.Args[1:])
	}
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
