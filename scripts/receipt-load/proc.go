// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/proxyhealth"
)

type procSample struct {
	at    time.Time
	ticks uint64
	rss   int64
}

// localCommand builds a command for the validated local test binary. The
// context is attached through exec.CommandContext with a constant name; the
// resolved path and arguments are then set explicitly. The command runs in a
// pinned directory with a pinned environment.
func localCommand(ctx context.Context, binary, dir string, env []string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "pipelock")
	cmd.Err = nil
	cmd.Path = binary
	cmd.Args = append([]string{binary}, args...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.WaitDelay = time.Second
	return cmd
}

var listenTCP = func(ctx context.Context) (net.Listener, error) {
	return (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
}

func freePort(ctx context.Context) (int, error) {
	l, err := listenTCP(ctx)
	if err != nil {
		return 0, err
	}
	tcp, ok := l.Addr().(*net.TCPAddr)
	if !ok {
		_ = l.Close()
		return 0, errors.New("listener address is not TCP")
	}
	return tcp.Port, l.Close()
}

func proxyExitedErr(addr string, exitErr error) error {
	if exitErr == nil {
		return fmt.Errorf("proxy exited before listening on %s", addr)
	}
	return fmt.Errorf("proxy exited before listening on %s: %w", addr, exitErr)
}

func checkProxyStillStarting(ctx context.Context, addr string, p *proxyProc) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-p.exited:
		return proxyExitedErr(addr, p.exitErr)
	default:
		return nil
	}
}

func awaitProxy(ctx context.Context, addr string, p *proxyProc, timeout time.Duration) error {
	// A different listener can briefly own the port between selection and
	// startup. A successful TCP dial alone must not start the workload.
	ready, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	client := &http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true},
		Timeout:       100 * time.Millisecond,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	var lastErr error
	for {
		if err := checkProxyStillStarting(ctx, addr, p); err != nil {
			return err
		}
		resp, err := proxyhealth.Get(ready, client, "http://"+addr)
		if err != nil {
			if lastErr == nil || ready.Err() == nil {
				lastErr = err
			}
		} else {
			_, stateErr := proxyhealth.ReadState(resp)
			_ = resp.Body.Close()
			if stateErr == nil && resp.StatusCode == http.StatusOK {
				if err := checkProxyStillStarting(ctx, addr, p); err != nil {
					return err
				}
				return nil
			}
			if stateErr != nil {
				lastErr = fmt.Errorf("GET /health status %d: %w", resp.StatusCode, stateErr)
			} else {
				lastErr = fmt.Errorf("GET /health status %d", resp.StatusCode)
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-p.exited:
			return proxyExitedErr(addr, p.exitErr)
		case <-ready.Done():
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if lastErr != nil {
				return fmt.Errorf("proxy did not listen on %s with a healthy /health response: %w", addr, lastErr)
			}
			return fmt.Errorf("proxy did not listen on %s with a healthy /health response", addr)
		case <-ticker.C:
		}
	}
}

var readProcessStat = os.ReadFile

func readProc(pid int) (procSample, error) {
	if runtime.GOOS != "linux" {
		return procSample{}, errors.New("process measurement unavailable: not linux")
	}
	data, err := readProcessStat(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return procSample{}, err
	}
	end := strings.LastIndexByte(string(data), ')')
	if end < 0 {
		return procSample{}, errors.New("invalid proc stat")
	}
	fields := strings.Fields(string(data[end+1:]))
	if len(fields) < 22 {
		return procSample{}, errors.New("short proc stat")
	}
	u, err := strconv.ParseUint(fields[11], 10, 64)
	if err != nil {
		return procSample{}, err
	}
	s, err := strconv.ParseUint(fields[12], 10, 64)
	if err != nil {
		return procSample{}, err
	}
	rssPages, err := strconv.ParseInt(fields[21], 10, 64)
	if err != nil {
		return procSample{}, err
	}
	return procSample{at: time.Now(), ticks: u + s, rss: rssPages * int64(os.Getpagesize())}, nil
}

func evidenceBytes(dir string) int64 {
	var total int64
	_ = filepath.WalkDir(dir, func(_ string, entry os.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			if info, statErr := entry.Info(); statErr == nil {
				total += info.Size()
			}
		}
		return nil
	})
	return total
}
