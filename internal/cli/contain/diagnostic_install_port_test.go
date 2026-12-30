// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
)

func TestDoorwayInstallRemedyPreservesPort(t *testing.T) {
	for _, port := range []int{defaultProxyPort, 1, 9432, 65535} {
		for _, condition := range []string{"missing definition", "drifted definition", "missing socket", "missing relay", "missing forwarder", "invalid relay", "unexpected pathname", "noncanonical unit"} {
			t.Run(strconv.Itoa(port)+"/"+condition, func(t *testing.T) {
				env := diagnosticDoorwayEnv(nil)
				env.port = port
				switch condition {
				case "missing definition":
					env.readFile = func(string) ([]byte, error) { return nil, os.ErrNotExist }
				case "drifted definition":
					env.readFile = func(path string) ([]byte, error) {
						if path == env.configPath {
							return []byte("containment: {}\n"), nil
						}
						return []byte("drifted"), nil
					}
				case "missing socket", "missing relay", "missing forwarder", "invalid relay":
					unit := testDoorwayProxySocket
					switch condition {
					case "missing relay", "invalid relay":
						unit = testDoorwayProxyRelay
					case "missing forwarder":
						unit = containedNamespaceForwarderUnit
					}
					state := systemctlNotFound
					if condition == "invalid relay" {
						state = "bad"
					}
					env = diagnosticDoorwayEnv(map[string]fakeUnitState{unit: {state, "inactive"}})
					env.port = port
				case "unexpected pathname":
					env.lstat = func(string) (os.FileInfo, error) { return fakeFileInfo{mode: 0o600}, nil }
				case "noncanonical unit":
					env.proxyForwarderSocketPath = "/etc/systemd/system/unexpected.socket"
				}
				want := "pipelock contain install"
				if port != defaultProxyPort {
					want += " --proxy-port " + strconv.Itoa(port)
				}
				got := doctorDoorwayState(context.Background(), env, nil)
				if got.status != statusFail || got.class != classInfra || !strings.Contains(got.remediation, "`"+want+"`") {
					t.Fatalf("doctor result = %+v, want fail/infra with command %q", got, want)
				}
				status, detail := probeManagedDoorwaySockets(context.Background(), env, nil)
				if status != statusFail || !strings.Contains(detail, "`"+want+"`") {
					t.Fatalf("verify result = %s %q, want fail with command %q", status, detail, want)
				}
			})
		}
	}
}

func expectedDiagnosticInstallCommand(port int) string {
	if port == 0 || port == defaultProxyPort {
		return "pipelock contain install"
	}
	return "pipelock contain install --proxy-port " + strconv.Itoa(port)
}

func TestDiagnosticInstallCommandPreservesPort(t *testing.T) {
	for _, port := range []int{0, defaultProxyPort, 1, 9432, 65535} {
		t.Run(strconv.Itoa(port), func(t *testing.T) {
			want := expectedDiagnosticInstallCommand(port)
			if got := installCommandForPort(port); got != want {
				t.Fatalf("install command = %q, want %q", got, want)
			}
			if got := installRemedyForPort(port); got != "rerun `"+want+"`" {
				t.Fatalf("install remedy = %q", got)
			}
		})
	}
}

func TestDoorwayCombinedInstallRemedyPreservesPort(t *testing.T) {
	env := diagnosticDoorwayEnv(map[string]fakeUnitState{testDoorwayProxyRelay: {"bad", systemctlFailed}})
	env.port = 9432
	env.lstat = func(string) (os.FileInfo, error) { return fakeFileInfo{mode: 0o600}, nil }
	got := doctorDoorwayState(t.Context(), env, nil)
	want := "rerun `pipelock contain install --proxy-port 9432`"
	if got.status != statusFail || got.class != classInfra || strings.Count(got.remediation, want) != 2 ||
		!strings.Contains(got.detail, "invalid or unreadable") || !strings.Contains(got.detail, "not a socket") {
		t.Fatalf("combined result = %+v", got)
	}
	for _, remedy := range []string{
		namespaceForwarderRemedy(containedNamespaceForwarderUnit, systemctlNotFound, "inactive", env.port),
		doorwayRecoveryRemedy(managedDoorway{}, doorwayUnitState{}, doorwayUnitState{}, doorwayUnitState{enabled: systemctlNotFound}, env.port),
	} {
		if !strings.Contains(remedy, want) {
			t.Fatalf("missing forwarder remedy = %q", remedy)
		}
	}
}

func TestDiagnosticCommandsPreserveInstallPort(t *testing.T) {
	origDoctor, origVerify := doctorEnvFactory, verifyEnvFactory
	t.Cleanup(func() { doctorEnvFactory, verifyEnvFactory = origDoctor, origVerify })
	for _, diagnostic := range []string{"doctor", "verify"} {
		for _, port := range []int{defaultProxyPort, 9432} {
			for _, jsonOutput := range []bool{false, true} {
				t.Run(diagnostic+"/"+strconv.Itoa(port)+"/json="+strconv.FormatBool(jsonOutput), func(t *testing.T) {
					var selectedPort func() int
					doctorEnvFactory = func() *doctorEnv {
						env := allPassDoctorEnv(t)
						base := diagnosticDoorwayEnv(nil)
						base.readFile = func(string) ([]byte, error) { return nil, os.ErrNotExist }
						env.doorwaySockets = doctorDoorwaySocketReader(base, env)
						selectedPort = func() int { return env.port }
						return env
					}
					verifyEnvFactory = func() *probeEnv {
						env := allPassEnv(t)
						read := env.readFile
						env.readFile = func(path string) ([]byte, error) {
							if path == env.proxyForwarderSocketPath {
								return nil, os.ErrNotExist
							}
							return read(path)
						}
						env.networkNamespaceProbe = func(ctx context.Context, probe *probeEnv) (string, string) {
							return probeManagedDoorwaySockets(ctx, probe, nil)
						}
						selectedPort = func() int { return env.port }
						return env
					}
					cmd := Cmd()
					args := []string{diagnostic}
					if port != defaultProxyPort {
						args = append(args, "--port", strconv.Itoa(port))
					}
					if jsonOutput {
						args = append(args, "--json")
					}
					var output bytes.Buffer
					cmd.SetOut(&output)
					cmd.SetErr(&output)
					cmd.SetArgs(args)
					err := cmd.Execute()
					want := "rerun `" + expectedDiagnosticInstallCommand(port) + "`"
					if err == nil || cliutil.ExitCodeOf(err) != cliutil.ExitGeneral || !strings.Contains(output.String(), want) {
						t.Fatalf("command error = %v, output = %s; want failing diagnostic with %q", err, output.String(), want)
					}
					if selectedPort == nil || selectedPort() != port {
						t.Fatalf("command did not select port %d", port)
					}
				})
			}
		}
	}
}

func TestDiagnosticCommandsRejectInvalidInstallPort(t *testing.T) {
	origDoctor, origVerify := doctorEnvFactory, verifyEnvFactory
	t.Cleanup(func() { doctorEnvFactory, verifyEnvFactory = origDoctor, origVerify })
	doctorEnvFactory = func() *doctorEnv { t.Fatal("invalid port reached doctor probes"); return nil }
	verifyEnvFactory = func() *probeEnv { t.Fatal("invalid port reached verify probes"); return nil }
	for _, diagnostic := range []string{"doctor", "verify"} {
		for _, port := range []string{"0", "-1", "65536", "9432;false"} {
			t.Run(diagnostic+"/"+port, func(t *testing.T) {
				cmd := Cmd()
				var output bytes.Buffer
				cmd.SetOut(&output)
				cmd.SetErr(&output)
				cmd.SetArgs([]string{diagnostic, "--port", port})
				if err := cmd.Execute(); err == nil || strings.Contains(output.String(), "contain install") {
					t.Fatalf("invalid port error = %v, output = %q", err, output.String())
				}
			})
		}
	}
}

func TestDiagnosticMissingConfigForSeparateListener(t *testing.T) {
	for _, port := range []int{defaultProxyPort, 9432} {
		t.Run(strconv.Itoa(port), func(t *testing.T) {
			const target = "127.0.0.1:8889"
			const cfg = "containment:\n  agent_listener: " + target + "\n"
			want := "`" + expectedDiagnosticInstallCommand(port) + " --config ./pipelock.yaml --dry-run`"
			env := diagnosticDoorwayEnv(nil)
			env.port = port
			env.configPath = filepath.Join(t.TempDir(), "pipelock.yaml")
			read := env.readFile
			restored := false
			env.readFile = func(path string) ([]byte, error) {
				switch path {
				case env.proxyForwarderServicePath:
					return []byte(renderContainedProxyForwarderUnitTo(env.pipelockTarget, env.proxyUserName, target)), nil
				case env.configPath:
					if restored {
						return []byte(cfg), nil
					}
					return nil, &os.PathError{Op: "open", Path: path, Err: os.ErrNotExist}
				}
				return read(path)
			}
			result := doctorDoorwayState(t.Context(), env, nil)
			if result.status != statusFail || strings.Contains(result.detail, "drifted") || !strings.Contains(result.remediation, want) {
				t.Errorf("missing config for separate relay target: %+v, want failure with %q", result, want)
			}
			status, detail := probeManagedDoorwaySockets(t.Context(), env, nil)
			if status != statusFail || !strings.Contains(detail, want) {
				t.Errorf("verify with missing config = %s %q, want failure with %q", status, detail, want)
			}
			restored = true
			if status, detail := probeManagedDoorwaySockets(t.Context(), env, nil); status != statusPass {
				t.Errorf("restored listener = %s %q, want pass", status, detail)
			}
		})
	}
}

func TestDiagnosticMissingConfigBeforeUpgrade(t *testing.T) {
	for _, tc := range []struct {
		header string
		port   int
	}{{testUpgradeHeader, defaultProxyPort}, {testUpgradeCustomHeader, 9432}, {"invalid", 0}} {
		t.Run(strconv.Itoa(tc.port), func(t *testing.T) {
			env := testUpgradeEnv(t)
			env.configPath += ".missing"
			if err := writeFileAtomic(env.nftRulesPath, []byte(tc.header), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := preflightUpgradeManagedConfig(t.Context(), env)
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("missing config at upgrade: %v", err)
			}
			if tc.port == 0 {
				if strings.Contains(err.Error(), "contain install") {
					t.Fatalf("advice guessed the port without a valid header: %v", err)
				}
				return
			}
			want := "`" + expectedDiagnosticInstallCommand(tc.port) + " --config ./pipelock.yaml --dry-run`"
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("missing config at upgrade: %v, want recovery preview %q", err, want)
			}
		})
	}
}

func TestDiagnosticPortHintPreservesLegacyForwarder(t *testing.T) {
	env := diagnosticDoorwayEnv(nil)
	env.nftRulesPath = "/etc/pipelock/managed.nft"
	want := renderContainedNamespaceForwarderUnit(env.pipelockTarget, env.agentUserName, env.port)
	old, ok := legacyNamespaceForwarderDefinition(want)
	if !ok {
		t.Fatal("could not derive legacy namespace forwarder")
	}
	env.readFile = func(path string) ([]byte, error) {
		switch path {
		case env.nftRulesPath:
			return []byte(testUpgradeCustomHeader), nil
		case env.namespaceForwarderServicePath:
			return []byte(old), nil
		default:
			return nil, os.ErrNotExist
		}
	}
	definitions := []doorwayDefinition{{path: env.namespaceForwarderServicePath, want: want, portBound: true}}
	got, legacy := observeDoorwayDefinitions(env, definitions, installRemedyForPort(env.port), false)
	if got.status != statusPass || !legacy {
		t.Fatalf("a port hint changed legacy forwarder recognition: %+v, legacy=%v", got, legacy)
	}
}

func TestDiagnosticProxyPortDisagreement(t *testing.T) {
	for _, ports := range []struct{ saved, checked int }{{9432, defaultProxyPort}, {defaultProxyPort, 9432}} {
		t.Run(strconv.Itoa(ports.saved), func(t *testing.T) {
			probe := makeProbeEnv(t)
			probe.port, probe.lookupUser = ports.checked, containTestLookup
			probe.nftRulesPath = filepath.Join(t.TempDir(), "managed.nft")
			saved := renderNFTRules(1000, 988, 987, ports.saved, probe.nftTable, probe.nftChain)
			probe.readFile = func(path string) ([]byte, error) {
				if path == probe.nftRulesPath {
					return []byte(saved), nil
				}
				return nil, os.ErrNotExist
			}
			probe.runCmd = func(context.Context, string, ...string) (string, int, error) {
				return nftListingForTest(saved), 0, nil
			}
			want := "--port " + strconv.Itoa(ports.saved)
			check := func(label, status, detail string) {
				t.Helper()
				if status != statusFail || !strings.Contains(detail, want) || !strings.Contains(detail, strconv.Itoa(ports.checked)) ||
					strings.Contains(detail, containmentHoleDetailPrefix) || strings.Contains(detail, "contain install") || strings.Contains(detail, "remove the offending") {
					t.Errorf("%s = %s %q, want failure advising %q before repair", label, status, detail, want)
				}
			}
			status, detail := probeNFTContainment(t.Context(), probe)
			check("verify rules", status, detail)
			doctor := &doctorEnv{port: ports.checked, agentUserName: testAgentUser}
			result := doctorChainStructureReader(probe, doctor)(t.Context())
			check("doctor rules", result.status, result.detail+" "+result.remediation)
			if result.class != classInfra || !strings.Contains(result.remediation, want) {
				t.Errorf("doctor must keep the failure actionable: %+v", result)
			}

			// A correctly installed launcher still fails a check against a different port.
			body := canonicalLaunchScript(ports.saved, defaultCABundlePath)
			probe.caBundlePath = defaultCABundlePath
			if err := os.WriteFile(probe.launchPath, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			status, detail = probeLaunchEnvAllowList(t.Context(), probe)
			check("launcher", status, detail)

			installed := diagnosticDoorwayEnv(nil)
			installed.port = ports.saved
			observed := *installed
			observed.port = ports.checked
			observed.nftRulesPath = probe.nftRulesPath
			observed.configPath = probe.configPath
			observed.readFile = func(path string) ([]byte, error) {
				switch path {
				case probe.nftRulesPath:
					return []byte(saved), nil
				case probe.configPath:
					return []byte("containment: {}\n"), nil
				}
				return installed.readFile(path)
			}
			status, detail = probeManagedDoorwaySockets(t.Context(), &observed, nil)
			check("doorway", status, detail)

			// A third port isn't explained by the disagreement. Keep the
			// original warning when the live state also differs from the file.
			other := renderNFTRules(1000, 988, 987, 10432, probe.nftTable, probe.nftChain)
			probe.runCmd = func(context.Context, string, ...string) (string, int, error) {
				return nftListingForTest(other), 0, nil
			}
			result = doctorChainStructureReader(probe, doctor)(t.Context())
			if result.status != statusFail || !strings.Contains(result.detail, containmentHoleDetailPrefix) ||
				strings.Contains(result.remediation, want) {
				t.Errorf("unexpected advice for independent drift: %+v", result)
			}

			probe.port = ports.saved
			if status, detail = probeLaunchEnvAllowList(t.Context(), probe); status != statusPass {
				t.Errorf("matching launcher = %s %q", status, detail)
			}
		})
	}
}

func TestDiagnosticPortHintDoesNotMaskIndependentDrift(t *testing.T) {
	const (
		savedPort   = 9432
		checkedPort = defaultProxyPort
		thirdPort   = 10432
	)
	savedRules := renderNFTRules(1000, 988, 987, savedPort, defaultNFTTable, defaultNFTChain)

	t.Run("nft_saved_port_plus_independent_rule", func(t *testing.T) {
		probe := makeProbeEnv(t)
		probe.port, probe.lookupUser = checkedPort, containTestLookup
		probe.nftRulesPath = filepath.Join(t.TempDir(), "managed.nft")
		probe.readFile = func(path string) ([]byte, error) {
			if path == probe.nftRulesPath {
				return []byte(savedRules), nil
			}
			if path == probe.configPath {
				return []byte("containment: {}\n"), nil
			}
			return nil, os.ErrNotExist
		}
		const anchor = "meta skuid 987 ip daddr 127.0.0.1 tcp dport 9432 accept"
		const accept = "ip daddr 198.51.100.10 tcp dport 443 accept # handle 1099"
		for _, tc := range []struct {
			name, rule, want, remedy string
			wantHole                 bool
		}{
			{"agent_uid", "meta skuid 987 " + accept, "198.51.100.10", "remove the offending", true},
			{"no_uid", accept, "unexpected verdict before agent drop", "inspect the unexpected", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				listing := strings.Replace(nftListingForTest(savedRules), anchor, anchor+"\n\t\t"+tc.rule, 1)
				probe.runCmd = func(context.Context, string, ...string) (string, int, error) {
					return listing, 0, nil
				}
				check := func(label, status, detail, remedy string) {
					t.Helper()
					if status != statusFail || !strings.Contains(detail, tc.want) ||
						strings.Contains(detail, containmentHoleDetailPrefix) != tc.wantHole ||
						strings.Contains(detail+remedy, "--port 9432") {
						t.Errorf("%s hid independent rule: %s %q %q", label, status, detail, remedy)
					}
				}
				status, detail := probeNFTContainment(t.Context(), probe)
				check("verify", status, detail, "")
				doctor := &doctorEnv{
					port: checkedPort, agentUserName: testAgentUser,
					readFile: probe.readFile, nftRulesPath: probe.nftRulesPath,
				}
				result := doctorChainStructureReader(probe, doctor)(t.Context())
				check("doctor", result.status, result.detail, result.remediation)
				if !strings.Contains(result.remediation, tc.remedy) {
					t.Errorf("doctor remedy = %q, want %q", result.remediation, tc.remedy)
				}
			})
		}
	})

	t.Run("launcher_saved_http_proxy_with_tampered_https_or_ca", func(t *testing.T) {
		for _, tc := range []struct {
			name, oldVal, newVal, wantVar string
		}{
			{"third_port_https_proxy", "HTTPS_PROXY=http://127.0.0.1:9432", "HTTPS_PROXY=http://127.0.0.1:" + strconv.Itoa(thirdPort), "HTTPS_PROXY"},
			{"tampered_ca_bundle", "SSL_CERT_FILE=" + defaultCABundlePath, "SSL_CERT_FILE=/tmp/untrusted.pem", "SSL_CERT_FILE"},
			{"split_port_https_proxy", "HTTPS_PROXY=http://127.0.0.1:9432", "HTTPS_PROXY=http://127.0.0.1:" + strconv.Itoa(checkedPort), "HTTP_PROXY"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				probe := makeProbeEnv(t)
				probe.port, probe.caBundlePath = checkedPort, defaultCABundlePath
				probe.nftRulesPath = filepath.Join(t.TempDir(), "managed.nft")
				probe.readFile = func(path string) ([]byte, error) {
					if path == probe.nftRulesPath {
						return []byte(savedRules), nil
					}
					return nil, os.ErrNotExist
				}
				body := strings.Replace(canonicalLaunchScript(savedPort, defaultCABundlePath), tc.oldVal, tc.newVal, 1)
				if err := os.WriteFile(probe.launchPath, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
				status, detail := probeLaunchEnvAllowList(t.Context(), probe)
				if status != statusFail || !strings.Contains(detail, tc.wantVar) ||
					!strings.Contains(detail, "reinstall with `pipelock contain install`") ||
					strings.Contains(detail, "--port 9432") {
					t.Errorf("launcher masked %s drift behind port hint: %s %q", tc.name, status, detail)
				}
			})
		}
	})

	t.Run("doorway_third_port_or_drifted_units", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			configYAML  string
			mutateProxy func(*probeEnv) string
			mutateNetns func(*probeEnv) string
			wantDetail  string
			wantHint    bool
		}{
			{
				name:       "third_port_proxy_relay",
				configYAML: "containment: {}\n",
				mutateProxy: func(e *probeEnv) string {
					return renderContainedProxyForwarderUnitTo(e.pipelockTarget, e.proxyUserName, systemdListenAddress("127.0.0.1", thirdPort))
				},
				wantDetail: "is missing or drifted",
			},
			{
				name:       "drifted_simple_namespace_forwarder_after_matching_proxy",
				configYAML: "containment: {}\n",
				mutateNetns: func(e *probeEnv) string {
					return strings.Replace(renderContainedNamespaceForwarderUnit(e.pipelockTarget, e.agentUserName, savedPort), "Type=notify\n", "Type=simple\n", 1)
				},
				wantDetail: "uses Type=simple without bind readiness",
			},
			{
				name:       "split_port_proxy_saved_netns_checked",
				configYAML: "containment: {}\n",
				mutateNetns: func(e *probeEnv) string {
					return renderContainedNamespaceForwarderUnit(e.pipelockTarget, e.agentUserName, checkedPort)
				},
				wantDetail: "is missing or drifted",
			},
			{
				name:       "separate_agent_listener_drifted_proxy_relay",
				configYAML: "containment:\n  agent_listener: 127.0.0.1:19999\n",
				mutateProxy: func(e *probeEnv) string {
					return renderContainedProxyForwarderUnitTo(e.pipelockTarget, e.proxyUserName, systemdListenAddress("127.0.0.1", savedPort))
				},
				wantDetail: "is missing or drifted",
			},
			{
				name:       "separate_agent_listener_healthy_on_saved_port",
				configYAML: "containment:\n  agent_listener: 127.0.0.1:19999\n",
				mutateProxy: func(e *probeEnv) string {
					return renderContainedProxyForwarderUnitTo(e.pipelockTarget, e.proxyUserName, "127.0.0.1:19999")
				},
				wantDetail: "does not match the requested setup",
				wantHint:   true,
			},
			{
				name:       "legacy_simple_namespace_forwarder_healthy_on_saved_port",
				configYAML: "containment:\n  agent_listener: 127.0.0.1:19999\n",
				mutateProxy: func(e *probeEnv) string {
					return renderContainedProxyForwarderUnitTo(e.pipelockTarget, e.proxyUserName, "127.0.0.1:19999")
				},
				mutateNetns: func(e *probeEnv) string {
					old, ok := legacyNamespaceForwarderDefinition(renderContainedNamespaceForwarderUnit(e.pipelockTarget, e.agentUserName, savedPort))
					if !ok {
						t.Fatal("could not derive legacy namespace forwarder")
					}
					return old
				},
				wantDetail: "does not match the requested setup",
				wantHint:   true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				installed := diagnosticDoorwayEnv(nil)
				installed.port = savedPort
				observed := *installed
				observed.port = checkedPort
				observed.nftRulesPath = "/etc/pipelock/managed.nft"
				observed.configPath = "/etc/pipelock/pipelock.yaml"
				observed.readFile = func(path string) ([]byte, error) {
					switch path {
					case observed.nftRulesPath:
						return []byte(savedRules), nil
					case observed.configPath:
						return []byte(tc.configYAML), nil
					case observed.proxyForwarderServicePath:
						if tc.mutateProxy != nil {
							return []byte(tc.mutateProxy(&observed)), nil
						}
					case observed.namespaceForwarderServicePath:
						if tc.mutateNetns != nil {
							return []byte(tc.mutateNetns(&observed)), nil
						}
					}
					return installed.readFile(path)
				}
				status, detail := probeManagedDoorwaySockets(t.Context(), &observed, nil)
				if status != statusFail || !strings.Contains(detail, tc.wantDetail) {
					t.Errorf("doorway = %s %q, want fail containing %q", status, detail, tc.wantDetail)
				}
				hasHint := strings.Contains(detail, "--port 9432")
				if hasHint != tc.wantHint {
					t.Errorf("doorway port hint = %v, want %v: %q", hasHint, tc.wantHint, detail)
				}
			})
		}
	})
}

func TestDiagnosticMissingGuardedConfigPreviewsOriginalFile(t *testing.T) {
	for _, port := range []int{defaultProxyPort, 9432} {
		t.Run(strconv.Itoa(port), func(t *testing.T) {
			probe := makeProbeEnv(t)
			probe.port = port
			probe.lookupUser = containTestLookup
			probe.nftRulesPath = filepath.Join(t.TempDir(), "managed.nft")
			plain := renderNFTRules(1000, 988, 987, port, probe.nftTable, probe.nftChain)
			guarded := renderNFTRulesWithServices(nftRuleOptions{
				OperatorUID: 1000, ProxyUID: 988, AgentUID: 987, ProxyPort: port,
				Table: probe.nftTable, Chain: probe.nftChain, AgentListener: "127.0.0.1:8889",
			})
			want := "`" + expectedDiagnosticInstallCommand(port) + " --config ./pipelock.yaml --dry-run`"
			for _, tc := range []struct {
				name, saved, live, problem, doctorStatus string
			}{
				{"absent chain", guarded, "", "managed listener config is missing", statusUnknown},
				{"saved only", guarded, plain, "managed listener config is missing", statusUnknown},
				{"saved and live", guarded, guarded, "owner guard", statusUnknown},
				{"live only", plain, guarded, "owner guard", statusFail},
			} {
				t.Run(tc.name, func(t *testing.T) {
					probe.readFile = func(path string) ([]byte, error) {
						if path == probe.nftRulesPath {
							return []byte(tc.saved), nil
						}
						return nil, os.ErrNotExist
					}
					probe.runCmd = func(context.Context, string, ...string) (string, int, error) {
						if tc.live == "" {
							return "No such file or directory", 1, nil
						}
						return nftListingForTest(tc.live), 0, nil
					}
					status, detail := probeNFTContainment(t.Context(), probe)
					if status != statusFail || !strings.Contains(detail, tc.problem) || strings.Count(detail, want) != 1 ||
						strings.Contains(detail, "no listener is configured") || strings.Contains(detail, "reload-nft-rules") {
						t.Errorf("verify = %s %q, want failure with %q and %q", status, detail, tc.problem, want)
					}
					doctor := &doctorEnv{port: port, agentUserName: testAgentUser}
					got := doctorChainStructureReader(probe, doctor)(t.Context())
					if got.status != tc.doctorStatus || got.class != classInfra || !strings.Contains(got.detail, tc.problem) ||
						!strings.Contains(got.remediation, want) || strings.Contains(got.detail+got.remediation, "reload-nft-rules") {
						t.Errorf("doctor = %+v, want %s with %q and %q", got, tc.doctorStatus, tc.problem, want)
					}
				})
			}
		})
	}
}

func TestDiagnosticSiblingInstallRemediesPreservePort(t *testing.T) {
	for _, port := range []int{defaultProxyPort, 9432} {
		t.Run(strconv.Itoa(port), func(t *testing.T) {
			want := expectedDiagnosticInstallCommand(port)
			env := newDoctorEnv(t, func([]string) (string, int, error) { return "sudo: unknown user pipelock-agent", 1, nil })
			env.port = port
			for _, check := range []func(context.Context, *doctorEnv) doctorResult{checkCurlThroughProxy, checkPythonThroughProxy, checkNodeThroughProxy, checkDNSFailure, checkRawEgressBlocked} {
				result := check(t.Context(), env)
				if result.status != statusSkip || result.remediation != "run `"+want+"` first" {
					t.Fatalf("missing agent result = %+v", result)
				}
			}
			env.stat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
			if got := checkNodeThroughProxy(t.Context(), env); got.status != statusSkip || got.remediation != "re-run `"+want+"` to write the shim" {
				t.Fatalf("missing shim result = %+v", got)
			}
			probe := makeProbeEnv(t)
			probe.port = port
			probe.readFile = func(string) ([]byte, error) { return nil, os.ErrNotExist }
			if _, err := loadProbeConfig(probe); err == nil || !strings.Contains(err.Error(), "`"+want+" --config ./pipelock.yaml --dry-run`") {
				t.Fatalf("missing config error = %v", err)
			}
			status, detail := probeCurrentCAExport(t.Context(), probe)
			if status != statusFail || !strings.Contains(detail, "run `"+want+"` or `pipelock contain ca-refresh`") {
				t.Fatalf("missing CA result = %s %q", status, detail)
			}
			probe.lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
			status, detail = probeBrowserCATrustState(t.Context(), probe)
			if status != statusFail || !strings.Contains(detail, "rerun "+want+" so") {
				t.Fatalf("missing certutil result = %s %q", status, detail)
			}
			probe.networkNamespaceUnitPath = "/fixture/pipelock-agent-netns.service"
			probe.readFile = func(string) ([]byte, error) { return []byte("drifted"), nil }
			status, detail = probeAgentNetworkNamespaceForServices(t.Context(), probe, verifyLoopbackDeclaration{})
			if status != statusFail || !strings.HasSuffix(detail, "rerun `"+want+"`") {
				t.Fatalf("namespace drift result = %s %q", status, detail)
			}
			for _, states := range [][3]string{{systemctlMasked, systemctlActive, "static"}, {"disabled", systemctlActive, "static"}, {systemctlEnabled, "inactive", "static"}, {systemctlEnabled, systemctlActive, systemctlMasked}} {
				expiry := newExpiryProbeEnv(t, expiryTimerReply{out: states[0]}, expiryTimerReply{out: states[1]}, expiryTimerReply{out: states[2]})
				expiry.port = port
				if err := verifyNFTExpiryTimer(t.Context(), expiry); err == nil || !strings.HasSuffix(err.Error(), "rerun `"+want+"`") {
					t.Fatalf("expiry repair error = %v", err)
				}
			}
		})
	}
}

func TestDiagnosticLaunchEnvRemediesPreservePort(t *testing.T) {
	for _, port := range []int{defaultProxyPort, 9432} {
		canonical := canonicalLaunchScript(port, defaultCABundlePath)
		for _, body := range []string{
			"exec env HOME=/home/agent \"$TARGET\"\n",
			strings.Replace(canonical, "    SHELL=/bin/bash", "    SHELL=/bin/bash ; false", 1),
			canonical + canonical,
			strings.Replace(canonical, "    PATH=", "    HTTPS_PROXY=http://127.0.0.1:9 \\\n    PATH=", 1),
			strings.Replace(canonical, "    NO_PROXY=", "    NOT_PROXY=", 1),
			strings.Replace(canonical, "HTTPS_PROXY="+proxyURLFor(port), "HTTPS_PROXY=http://127.0.0.1:9", 1),
		} {
			env := makeProbeEnv(t)
			env.port, env.caBundlePath = port, defaultCABundlePath
			if err := os.WriteFile(env.launchPath, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			status, detail := probeLaunchEnvAllowList(t.Context(), env)
			if status != statusFail || !strings.HasSuffix(detail, "reinstall with `"+expectedDiagnosticInstallCommand(port)+"`") {
				t.Fatalf("launcher result = %s %q", status, detail)
			}
		}
	}
}

func expectedDiagnosticDoctorCommand(port int) string {
	if port == 0 || port == defaultProxyPort {
		return "pipelock contain doctor"
	}
	return "pipelock contain doctor --port " + strconv.Itoa(port)
}

func TestDiagnosticDisabledForwardingRemedyPreservesPort(t *testing.T) {
	for _, port := range []int{defaultProxyPort, 1, 9432, 65535} {
		t.Run(strconv.Itoa(port), func(t *testing.T) {
			env := allPassDoctorEnv(t)
			env.port = port
			env.configPath = filepath.Join(t.TempDir(), "pipelock.yaml")
			if err := os.WriteFile(env.configPath, []byte("forward_proxy:\n  enabled: false\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			got, done := checkDisabledForwardProxy(env)
			want := "set forward_proxy.enabled: true in " + env.configPath + " and rerun `" + expectedDiagnosticInstallCommand(port) + "`, then rerun `" + expectedDiagnosticDoctorCommand(port) + "`"
			if !done || got.status != statusFail || got.class != classInfra || got.remediation != want {
				t.Fatalf("disabled forwarding result = %+v, done=%t; want remediation %q", got, done, want)
			}
		})
	}
}

func TestDiagnosticDoctorCommandPreservesPort(t *testing.T) {
	for _, port := range []int{0, defaultProxyPort, 1, 9432, 65535} {
		t.Run(strconv.Itoa(port), func(t *testing.T) {
			if got, want := doctorCommandForPort(port), expectedDiagnosticDoctorCommand(port); got != want {
				t.Fatalf("doctor command = %q, want %q", got, want)
			}
		})
	}
}

func TestDiagnosticDoctorRechecksPreservePort(t *testing.T) {
	for _, port := range []int{defaultProxyPort, 9432} {
		t.Run(strconv.Itoa(port), func(t *testing.T) {
			base := diagnosticDoorwayEnv(nil)
			base.readFile = func(string) ([]byte, error) { return nil, os.ErrPermission }
			got := doctorDoorwaySocketReader(base, &doctorEnv{port: port})(t.Context())
			want := "restore access to the managed containment configuration and rerun `" + expectedDiagnosticDoctorCommand(port) + "`"
			if got.status != statusUnknown || got.class != classInfra || got.remediation != want {
				t.Fatalf("declaration recheck = %+v; want %q", got, want)
			}
			for _, input := range []struct {
				out string
				err error
			}{{err: os.ErrPermission}, {out: "sudo: a password is required"}} {
				got, done := classifyAgentRun(input.out, input.err, "curl", port)
				want := "re-run as root: sudo " + expectedDiagnosticDoctorCommand(port)
				if !done || got.status != statusSkip || got.remediation != want {
					t.Fatalf("root recheck = %+v, done=%t; want %q", got, done, want)
				}
			}
		})
	}
}

func TestDiagnosticDefinitionReadFailurePreservesPort(t *testing.T) {
	env := diagnosticDoorwayEnv(nil)
	env.port = 9432
	env.readFile = func(string) ([]byte, error) { return nil, errors.New("synthetic read failure") }
	got := doctorDoorwayState(t.Context(), env, nil)
	if got.status != statusFail || got.remediation != "rerun `pipelock contain install --proxy-port 9432`" || !strings.Contains(got.detail, "synthetic read failure") {
		t.Fatalf("definition read result = %+v", got)
	}
}

func TestDiagnosticSiblingReadFailuresPreservePort(t *testing.T) {
	const port = 9432
	want := "rerun `pipelock contain install --proxy-port 9432`"
	base := diagnosticDoorwayEnv(nil)
	base.readFile = func(string) ([]byte, error) { return []byte("containment:\n  loopback_services: invalid\n"), nil }
	if got := doctorDoorwaySocketReader(base, &doctorEnv{port: port})(t.Context()); got.status != statusFail || !strings.HasSuffix(got.remediation, want) {
		t.Fatalf("unusable declaration = %+v", got)
	}
	env := newDoctorEnv(t, func([]string) (string, int, error) { return "connection refused", 7, nil })
	env.port = port
	env.dropCounter = func(context.Context) (uint64, error) {
		return 0, &containmentBypassError{rule: "meta skuid 987 accept"}
	}
	if got := checkRawEgressBlocked(t.Context(), env); got.status != statusFail || !strings.HasSuffix(got.remediation, want) {
		t.Fatalf("definite boundary failure = %+v", got)
	}
	base = diagnosticDoorwayEnv(map[string]fakeUnitState{
		testDoorwayProxySocket:          {systemctlEnabled, "inactive"},
		containedNamespaceForwarderUnit: {"disabled", "inactive"},
	})
	base.port = port
	run := base.runCmd
	base.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
		if len(args) == 2 && args[1] == testDoorwayProxyRelay {
			return "", -1, os.ErrPermission
		}
		return run(ctx, name, args...)
	}
	got := doctorDoorwayState(t.Context(), base, nil)
	if got.status != statusFail || !strings.Contains(got.remediation, "systemctl enable --now "+containedNamespaceForwarderUnit) || strings.Contains(got.remediation, "contain install") {
		t.Fatalf("unreadable relay with definite forwarder failure = %+v", got)
	}
}

func TestDiagnosticBrowserCertutilDisappearancePreservesPort(t *testing.T) {
	installed, _ := newBrowserCAEnv(t)
	if _, err := establishAgentBrowserCATrust(t.Context(), installed); err != nil {
		t.Fatal(err)
	}
	probe := &probeEnv{
		port: 9432, agentHome: installed.agentHome, caExportPath: installed.caExportPath,
		platformFamily: installed.platformFamily, lookPath: installed.lookPath,
		stat: os.Stat, readFile: installed.readFile,
		runCmd: func(context.Context, string, ...string) (string, int, error) { return "", -1, exec.ErrNotFound },
	}
	status, detail := probeBrowserCATrustState(t.Context(), probe)
	if status != statusFail || !strings.Contains(detail, "rerun pipelock contain install --proxy-port 9432 so") {
		t.Fatalf("certutil disappeared after lookup = %s %q", status, detail)
	}
	if err := missingCertutilError(installed.platformFamily); !errors.Is(err, errCertutilMissing) || strings.Contains(err.Error(), "--proxy-port") {
		t.Fatalf("default installer certutil error changed: %v", err)
	}
}
