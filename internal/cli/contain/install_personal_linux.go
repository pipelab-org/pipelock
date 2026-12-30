// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/pflag"
	"golang.org/x/sys/unix"
	"gopkg.in/yaml.v3"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
)

const personalUnitDir = ".config/systemd/user"

var errPersonalAddress = errors.New("personal proxy address is unknown")

func personalListeners(pid, uid int) []string {
	return personalListenersAt("/proc", pid, uid)
}

// Inspect only the user unit's main process. A port held by some other
// process under the same account isn't a reason to stop this service.
// Match its socket descriptors against listeners in the installer's network
// namespace. A missing or incomplete view gives no evidence of separation.
func personalListenersAt(proc string, pid, uid int) []string {
	if pid <= 1 || uid < 0 {
		return nil
	}
	root, err := os.OpenRoot(filepath.Join(proc, strconv.Itoa(pid)))
	if err != nil {
		return nil
	}
	defer func() { _ = root.Close() }()
	status, err := root.ReadFile("status")
	if err != nil {
		return nil
	}
	if owner, err := effectiveUIDFromProcStatus(status); err != nil || owner != uid {
		return nil
	}
	fds, err := root.Open("fd")
	if err != nil {
		return nil
	}
	defer func() { _ = fds.Close() }()
	names, err := fds.Readdirnames(-1)
	if err != nil {
		return nil
	}
	sockets := make(map[string]bool)
	for _, name := range names {
		link, err := root.Readlink("fd/" + name)
		if errors.Is(err, fs.ErrNotExist) {
			continue // An unrelated descriptor may have closed in the meantime.
		}
		if err != nil {
			return nil
		}
		if strings.HasPrefix(link, "socket:[") {
			sockets[link] = true
		}
	}
	var listeners []string
	for _, table := range []string{"tcp", "tcp6"} {
		err := cliutil.WalkTCPListeners(filepath.Join(proc, "net", table), func(ip net.IP, port uint16, inode uint64) {
			if sockets["socket:["+strconv.FormatUint(inode, 10)+"]"] {
				listeners = append(listeners, net.JoinHostPort(ip.String(), strconv.Itoa(int(port))))
			}
		})
		if table == "tcp6" && errors.Is(err, fs.ErrNotExist) {
			continue // IPv6 can be disabled on the host.
		}
		if err != nil {
			return nil
		}
	}
	return listeners
}

// Inspect the standard per-user unit, without executing user code or asking
// systemd to open a login session. WantedBy alone does not enable a unit.
func readPersonalProxy(home string) (personalProxy, error) {
	var proxy personalProxy
	if !filepath.IsAbs(home) || filepath.Clean(home) == "/" {
		return proxy, errPersonalAddress
	}
	root, err := os.OpenRoot(home)
	if errors.Is(err, fs.ErrNotExist) {
		return proxy, nil
	}
	if err != nil {
		return proxy, err
	}
	defer func() { _ = root.Close() }()
	unit := filepath.Join(personalUnitDir, defaultServiceName)
	for _, target := range []string{"default.target.wants", "default.target.requires", "basic.target.wants", "basic.target.requires"} {
		link := filepath.Join(personalUnitDir, target, defaultServiceName)
		dest, err := root.Readlink(link)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return proxy, err
		}
		if !filepath.IsAbs(dest) {
			dest = filepath.Join(home, filepath.Dir(link), dest)
		}
		if filepath.Clean(dest) != filepath.Join(home, unit) {
			return proxy, errPersonalAddress
		}
		proxy.enabled = true
	}
	body, err := readPersonalFile(root, unit)
	if errors.Is(err, fs.ErrNotExist) && !proxy.enabled {
		return proxy, nil
	}
	if err != nil {
		return proxy, err
	}
	// Only claim a known address from a direct launch. A reset followed
	// by a new ExecStart in a per-user drop-in replaces the original.
	dropIns, err := personalUnitDropIns(root, unit+".d")
	if err != nil {
		return proxy, err
	}
	var start, workingDir string
	for _, file := range append([]string{unit}, dropIns...) {
		if file != unit {
			body, err = readPersonalFile(root, file)
			if err != nil {
				return proxy, err
			}
		}
		assignments, _ := scanServiceSection(string(body))
		for _, a := range assignments {
			switch a.key {
			case "WorkingDirectory":
				workingDir = a.value
			case "ExecStart":
				if start != "" && a.value != "" {
					return proxy, errPersonalAddress
				}
				start = a.value
			}
		}
	}
	proxy.listen, err = personalProxyListen(root, home, workingDir, start)
	return proxy, err
}

// Glob ignores directory read errors. An unreadable override directory
// means the effective address is unknown, not the one in the main unit.
func personalUnitDropIns(root *os.Root, dir string) ([]string, error) {
	file, err := root.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	names, err := file.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, name := range names {
		if strings.HasSuffix(name, ".conf") && !strings.HasPrefix(name, ".") {
			files = append(files, filepath.Join(dir, name))
		}
	}
	slices.Sort(files)
	return files, nil
}

// Unit text and the named config belong to the operator. Keep reads within
// the home, never wait on a pipe, and never print their contents or errors.
func readPersonalFile(root *os.Root, path string) ([]byte, error) {
	file, err := root.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errPersonalAddress
	}
	data, err := io.ReadAll(io.LimitReader(file, maxCmdOutputBytes+1))
	if err != nil || len(data) > maxCmdOutputBytes {
		return nil, errPersonalAddress
	}
	return data, nil
}

func personalProxyListen(root *os.Root, home, workingDir, start string) (string, error) {
	if strings.ContainsAny(start, "$\\") {
		return "", errPersonalAddress
	}
	if strings.Contains(start, "'") {
		if strings.Contains(start, "\"") {
			return "", errPersonalAddress
		}
		start = strings.ReplaceAll(start, "'", "\"")
	}
	argv, err := splitSystemdShowTokens(start)
	if err != nil || len(argv) < 2 || filepath.Base(argv[0]) != "pipelock" || argv[1] != "run" {
		return "", errPersonalAddress
	}
	flags := pflag.NewFlagSet("run", pflag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.ParseErrorsAllowlist.UnknownFlagsHandling = pflag.IgnoreUnknownFlag
	listen := flags.StringP("listen", "l", "", "")
	source := flags.StringP("config", "c", "", "")
	// Consume attached mode values as one argument. Otherwise pflag
	// can read the letters in -mbalanced as additional short flags.
	flags.StringP("mode", "m", "", "")
	if err := flags.Parse(argv[2:]); err != nil {
		return "", errPersonalAddress
	}
	address := *listen
	if !flags.Changed("listen") {
		address = config.DefaultListen
		if *source != "" {
			path := strings.ReplaceAll(*source, "%h", home)
			if !filepath.IsAbs(path) {
				// User services start in the user's home unless the unit
				// selects a different working directory (systemd.exec).
				if workingDir == "" || workingDir == "~" {
					workingDir = home
				}
				base := strings.ReplaceAll(workingDir, "%h", home)
				if !filepath.IsAbs(base) || strings.ContainsAny(base, "%$\\") {
					return "", errPersonalAddress
				}
				path = filepath.Join(base, path)
			}
			rel, err := filepath.Rel(home, path)
			if err != nil || !filepath.IsLocal(rel) || strings.Contains(path, "%") {
				return "", errPersonalAddress
			}
			data, err := readPersonalFile(root, rel)
			if err != nil {
				return "", err
			}
			var cfg struct {
				FetchProxy struct {
					Listen string `yaml:"listen"`
				} `yaml:"fetch_proxy"`
			}
			if yaml.Unmarshal(data, &cfg) != nil {
				return "", errPersonalAddress
			}
			if cfg.FetchProxy.Listen != "" {
				address = cfg.FetchProxy.Listen
			}
		}
	}
	if proxyListenerPort(address, 0) == 0 {
		return "", errPersonalAddress
	}
	return address, nil
}
