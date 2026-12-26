// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package contain

import (
	"context"
	"encoding/hex"
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// ProxyService is one observation from the local system manager. Only a
// running MainPID with its own reload status can identify a proxy run.
type ProxyService struct {
	Stopped      bool
	PID          int
	InvocationID string
	InstanceID   string
	Generation   uint64
}

// Accept ordinary literal system service names per systemd.unit(5), including
// named instances. No patterns, options, templates or paths.
var proxyUnitName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9:_.-]*(@[A-Za-z0-9:_.-]+)?\.service$`)

// ErrProxyNotifyAccess means the running unit cannot supply status that
// systemd attributes exclusively to its main process.
var ErrProxyNotifyAccess = errors.New("service matching requires NotifyAccess=main")

// ValidProxyUnit checks a literal service name for use with ReadProxyService.
func ValidProxyUnit(unit string) bool { return len(unit) <= 255 && proxyUnitName.MatchString(unit) }

// ReadProxyService uses the same fixed system manager, bounded output and
// exact unit ID check as managed launches. Never return free-form StatusText.
func ReadProxyService(ctx context.Context, unit string) (ProxyService, error) {
	if !ValidProxyUnit(unit) {
		return ProxyService{}, errors.New("expected a literal system service unit such as pipelock.service")
	}
	out, code, err := lifecycleSystemctl(ctx, "show", unit, "--property=Id,LoadState,ActiveState,SubState,MainPID,InvocationID,NotifyAccess,StatusText")
	if err != nil {
		return ProxyService{}, err
	}
	fields, err := parseLifecycleSystemdShow(unit, out, code)
	if err != nil {
		return ProxyService{}, err
	}
	return parseProxyService(fields)
}

// reloadSystemdStatusLocked emits rand.Text() (at least 128 bits, so 26
// or more base32 characters). Require the remaining fixed fields too. The
// verdict and policy hash are not used to infer service health.
var proxyRunStatus = regexp.MustCompile(`^config [a-z_]+ instance=([A-Z2-7]{26,}) generation=([1-9][0-9]*) policy=\S* pending_restart=(true|false)( |:|$)`)

func parseProxyService(m map[string]string) (ProxyService, error) {
	unavailable := errors.New("cannot confirm the current proxy invocation from the system manager")
	if m["LoadState"] != "loaded" {
		return ProxyService{}, unavailable
	}
	if (m["ActiveState"] == "inactive" || m["ActiveState"] == "failed") && m["MainPID"] == "0" {
		return ProxyService{Stopped: true}, nil
	}
	if m["ActiveState"] != "active" || m["SubState"] != "running" || m["NotifyAccess"] == "" {
		return ProxyService{}, unavailable
	}
	if m["NotifyAccess"] != "main" {
		return ProxyService{}, ErrProxyNotifyAccess
	}
	pid, err := systemdMainPID(m["MainPID"])
	if err != nil || strconv.Itoa(pid) != m["MainPID"] {
		return ProxyService{}, unavailable
	}
	id := m["InvocationID"]
	decoded, err := hex.DecodeString(id)
	if err != nil || len(decoded) != 16 || id == strings.Repeat("0", 32) {
		return ProxyService{}, unavailable
	}
	status := m["StatusText"]
	match := proxyRunStatus.FindStringSubmatch(status)
	if match == nil || strings.Count(status, "instance=") != 1 || strings.Count(status, "generation=") != 1 {
		return ProxyService{}, unavailable
	}
	generation, err := strconv.ParseUint(match[2], 10, 64)
	if err != nil {
		return ProxyService{}, unavailable
	}
	return ProxyService{PID: pid, InvocationID: id, InstanceID: match[1], Generation: generation}, nil
}
