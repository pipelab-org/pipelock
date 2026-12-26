// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/proxy"
)

// configureResponseMemory applies the memory limit and returns the line that
// reports it, or "" without a limit. The caller prints it once the config is
// accepted, so a refused start prints only its error.
func configureResponseMemory() string {
	limit := debug.SetMemoryLimit(-1)
	source := "GOMEMLIMIT"
	var hard int64
	if runtime.GOOS == "linux" {
		if data, err := os.ReadFile("/proc/self/cgroup"); err == nil {
			mounts, _ := os.ReadFile("/proc/self/mountinfo")
			hard = cgroupMemory(string(data), string(mounts), "/sys/fs/cgroup")
		}
	}
	safe := hard - memoryHeadroom(hard) // 0 without a cgroup limit
	if !memoryLimitChosen() && safe > 0 {
		limit = safe
		debug.SetMemoryLimit(limit)
		source = "cgroup memory limit less headroom"
	}
	if limit == math.MaxInt64 {
		return ""
	}
	proxy.SetMemoryLimits(limit, safe)
	return fmt.Sprintf("Go memory limit: %d bytes (%s)\n", limit, source)
}

// memoryLimitChosen reports whether the operator set GOMEMLIMIT, including to
// "off". Go treats an empty value as unset.
func memoryLimitChosen() bool {
	return os.Getenv("GOMEMLIMIT") != ""
}

// memoryHeadroom is what a cgroup needs beyond the Go heap.
// https://go.dev/doc/gc-guide recommends 5-10%. The cgroup is also charged for
// kernel socket buffers, which don't shrink with the limit: downloads waiting
// their turn held about 30 MiB of them under load.
func memoryHeadroom(hard int64) int64 {
	return max(hard/10, min(64<<20, hard/4))
}

// cgroupMemory returns the smallest limit on the process's cgroup and the
// parents visible under root, or 0 if there is none.
func cgroupMemory(membership, mounts, root string) int64 {
	var smallest int64
	for line := range strings.Lines(membership) {
		fields := strings.SplitN(strings.TrimSpace(line), ":", 3)
		if len(fields) != 3 {
			continue
		}
		base, name := root, "memory.max"
		if fields[1] != "" {
			if !strings.Contains(","+fields[1]+",", ",memory,") {
				continue
			}
			base, name = legacyMemoryMount(fields[2], mounts, filepath.Join(root, "memory")), "memory.limit_in_bytes"
		}
		for dir := filepath.Join(base, filepath.Clean("/"+belowMount(fields[2], mounts, base))); ; dir = filepath.Dir(dir) {
			data, err := os.ReadFile(filepath.Clean(filepath.Join(dir, name)))
			if err == nil {
				v, e := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
				if e == nil && v > 0 && v < math.MaxInt64-(1<<20) && (smallest == 0 || v < smallest) {
					smallest = v
				}
			}
			if dir == base {
				break
			}
		}
	}
	return smallest
}

// legacyMemoryMount returns where cgroup v1's memory controller is mounted with
// group in view. It can share a mount with others, such as "cpu,memory".
func legacyMemoryMount(group, mounts, usual string) string {
	found := ""
	for line := range strings.Lines(mounts) {
		mount, filesystem, _ := strings.Cut(line, " - ")
		fields, kind := strings.Fields(mount), strings.Fields(filesystem)
		if len(fields) < 5 || len(kind) < 3 || kind[0] != "cgroup" || !strings.Contains(","+kind[2]+",", ",memory,") {
			continue
		}
		if _, ok := cutGroup(group, mountPath(fields[3])); !ok {
			continue
		}
		if at := mountPath(fields[4]); found == "" || at == usual {
			found = at
		}
	}
	if found == "" {
		return usual
	}
	return found
}

// mountPath decodes a mountinfo path. The kernel writes space, tab, newline and
// backslash there as octal escapes.
func mountPath(field string) string {
	return strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(field)
}

// belowMount returns where group sits under mountPoint. Membership is given
// from the top of the hierarchy, but a container may mount only part of it.
func belowMount(group, mounts, mountPoint string) string {
	top := "/"
	for line := range strings.Lines(mounts) {
		// https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html:
		// field 4 is the mount's root, field 5 its mount point.
		if fields := strings.Fields(line); len(fields) > 4 && mountPath(fields[4]) == mountPoint {
			top = mountPath(fields[3])
		}
	}
	if below, ok := cutGroup(group, top); ok {
		return below
	}
	return group
}

// cutGroup returns the part of group below top, if group is there at all.
func cutGroup(group, top string) (string, bool) {
	return strings.CutPrefix(group+"/", strings.TrimSuffix(top, "/")+"/")
}
