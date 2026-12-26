// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package cli

import (
	"context"
	"errors"

	"github.com/luckyPipewrench/pipelock/internal/cli/contain"
	"github.com/luckyPipewrench/pipelock/internal/mcp/localservice"
)

func newServiceCheck(unit string) (*serviceCheck, error) {
	if !contain.ValidProxyUnit(unit) {
		return nil, errors.New("--systemd-unit requires a literal service name such as pipelock.service")
	}
	return &serviceCheck{
		unit: unit,
		read: func(ctx context.Context) serviceRun {
			info, err := contain.ReadProxyService(ctx, unit)
			if errors.Is(err, contain.ErrProxyNotifyAccess) {
				return serviceRun{State: liveNotifyUnsupported}
			}
			if err != nil {
				return serviceRun{}
			}
			if info.Stopped {
				return serviceRun{State: "stopped"}
			}
			return serviceRun{State: "running", pid: info.PID, invocation: info.InvocationID, InstanceID: info.InstanceID, Generation: info.Generation}
		},
		holds: localservice.NewVerifier().CheckHolder,
	}, nil
}
