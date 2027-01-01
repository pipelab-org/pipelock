// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package selfupdate

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/spf13/cobra"

	releasetrust "github.com/luckyPipewrench/pipelock/internal/release"
)

// previewServer serves a release list, the latest Stable, and one release's assets.
func previewServer(t *testing.T, latest string, list []release, assets map[string][]byte) *releaseServer {
	t.Helper()
	rs := &releaseServer{assets: assets}
	mux := http.NewServeMux()
	withAssets := func(rel release, host string) release {
		for name := range assets {
			rel.Assets = append(rel.Assets, struct {
				Name string `json:"name"`
				URL  string `json:"browser_download_url"`
			}{name, "http://" + host + "/dl/" + name})
		}
		return rel
	}
	mux.HandleFunc("/repos/luckyPipewrench/pipelock/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(withAssets(release{TagName: latest}, r.Host))
	})
	mux.HandleFunc("/repos/luckyPipewrench/pipelock/releases", func(w http.ResponseWriter, r *http.Request) {
		out := make([]release, 0, len(list))
		for _, rel := range list {
			out = append(out, withAssets(rel, r.Host))
		}
		_ = json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("/dl/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(assets[strings.TrimPrefix(r.URL.Path, "/dl/")])
	})
	rs.srv = httptest.NewServer(mux)
	t.Cleanup(rs.srv.Close)
	return rs
}

func TestCheck_PreviewFollowsNewestPreviewOrStable(t *testing.T) {
	const stable = "v3.9.0"
	rel := func(tags ...string) []release {
		out := make([]release, 0, len(tags))
		for _, tag := range tags {
			out = append(out, release{TagName: tag})
		}
		return out
	}
	for _, tc := range []struct {
		name, current string
		list          []release
		want          string
		update        bool
	}{
		{"newer preview", "3.9.1-preview.202612220100", rel("v3.9.1-preview.202612230100", "v3.9.1-preview.202612220100", stable), "v3.9.1-preview.202612230100", true},
		{"list order does not matter", "3.9.1-preview.202612220100", rel(stable, "v3.9.1-preview.202612220100", "v3.9.1-preview.202612230100"), "v3.9.1-preview.202612230100", true},
		{"matching stable wins", "3.9.1-preview.202612230100", rel("v3.9.1", "v3.9.1-preview.202612230100"), "v3.9.1", true},
		{"next line's preview after stable", "3.9.1-preview.202612230100", rel("v3.9.2-preview.202612240100", "v3.9.1"), "v3.9.2-preview.202612240100", true},
		{"already newest", "3.9.1-preview.202612230100", rel("v3.9.1-preview.202612230100", stable), "v3.9.1-preview.202612230100", false},
		{"never back to an older stable", "3.9.1-preview.202612230100", rel(stable), stable, false},
		{"a draft is not offered", "3.9.1-preview.202612220100", append([]release{{TagName: "v3.9.1-preview.202612230100", Draft: true}}, rel("v3.9.1-preview.202612220100")...), "v3.9.1-preview.202612220100", false},
		{"other tags are not offered", "3.9.1-preview.202612220100", rel("verifier-v9.0.0", "v9", "v4.0.0-rc1", "v4.0.0-beta.1", "v3.9.1-preview.foo", "v3.9.1-preview.1-rc1", "v3.9.1-preview.01", "v3.9.1-preview.202612220100"), "v3.9.1-preview.202612220100", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := baseOptions(previewServer(t, stable, tc.list, nil), writeTargetBinary(t, "OLD"))
			opts.CurrentVersion = tc.current
			st, err := opts.Check(context.Background())
			if err != nil {
				t.Fatalf("Check: %v", err)
			}
			if st.LatestVersion != tc.want || st.UpdateAvailable != tc.update {
				t.Fatalf("got %q update=%v, want %q update=%v", st.LatestVersion, st.UpdateAvailable, tc.want, tc.update)
			}
		})
	}
}

func TestCheck_PreviewWithNoUsableReleaseFails(t *testing.T) {
	opts := baseOptions(previewServer(t, "verifier-v9.0.0", []release{{TagName: "v4.0.0-rc1"}}, nil), writeTargetBinary(t, "OLD"))
	opts.CurrentVersion = "3.9.1-preview.1"
	if _, err := opts.Check(context.Background()); !errors.Is(err, ErrInvalidReleaseTag) {
		t.Fatalf("err = %v, want ErrInvalidReleaseTag", err)
	}
}

// A page of release candidates can hide the Stable release. "latest" still names it.
func TestCheck_PreviewFindsStableMissingFromTheList(t *testing.T) {
	opts := baseOptions(previewServer(t, "v3.9.1", []release{{TagName: "v4.0.0-rc1"}, {TagName: "v4.0.0-rc2"}}, nil), writeTargetBinary(t, "OLD"))
	opts.CurrentVersion = "3.9.1-preview.1"
	st, err := opts.Check(context.Background())
	if err != nil || st.LatestVersion != "v3.9.1" || !st.UpdateAvailable {
		t.Fatalf("got %+v, %v", st, err)
	}
}

func TestRun_PreviewReleaseLookupErrorsChangeNothing(t *testing.T) {
	const list, latest = "/repos/luckyPipewrench/pipelock/releases", "/repos/luckyPipewrench/pipelock/releases/latest"
	for name, broken := range map[string]struct {
		path, body string
		code       int
		want       string
	}{
		"list refused":     {list, "", http.StatusInternalServerError, "fetching the release list"},
		"list malformed":   {list, "{", http.StatusOK, "parsing the release list"},
		"latest refused":   {latest, "", http.StatusInternalServerError, "fetching release metadata"},
		"latest malformed": {latest, "[", http.StatusOK, "parsing release metadata"},
	} {
		t.Run(name, func(t *testing.T) {
			mux := http.NewServeMux()
			for path, good := range map[string]string{list: `[{"tag_name":"v3.9.1-preview.2"}]`, latest: `{"tag_name":"v3.9.0"}`} {
				mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) {
					if path == broken.path {
						w.WriteHeader(broken.code)
						good = broken.body
					}
					_, _ = w.Write([]byte(good))
				})
			}
			srv := httptest.NewServer(mux)
			t.Cleanup(srv.Close)
			target := writeTargetBinary(t, "OLD")
			opts := baseOptions(&releaseServer{srv: srv}, target)
			opts.CurrentVersion = "3.9.1-preview.1"
			if _, err := opts.Run(context.Background()); err == nil || !strings.Contains(err.Error(), broken.want) {
				t.Fatalf("err = %v, want one from %q", err, broken.want)
			}
			if string(readT(target)) != "OLD" {
				t.Fatal("a failed lookup changed the binary")
			}
			if _, err := os.Stat(target + ".bak"); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a failed lookup left a backup: %v", err)
			}
		})
	}
}

// The prompt names one version. If another is newest by the time the answer comes,
// nothing is installed: a Stable release in its place would end the Preview.
func TestRunCommand_StopsWhenTheReleaseIsNotTheOneShown(t *testing.T) {
	const shown = "v3.9.1-preview.2"
	assets, _ := standardAssets(t, "v3.9.1", testGOOS)
	target := writeTargetBinary(t, "OLD")
	rs := previewServer(t, "v3.9.0", []release{{TagName: shown}}, assets)
	later := previewServer(t, "v3.9.1", []release{{TagName: "v3.9.1"}, {TagName: shown}}, assets)
	var lists atomic.Int32
	first, second := rs.srv.Config.Handler, later.srv.Config.Handler
	rs.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/releases") {
			lists.Add(1)
		}
		if lists.Load() > 1 {
			second.ServeHTTP(w, r)
			return
		}
		first.ServeHTTP(w, r)
	})
	opts := baseOptions(rs, target)
	opts.CurrentVersion = "3.9.1-preview.1"
	cmd := Cmd()
	cmd.SetIn(strings.NewReader("y\n"))
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	err := runCommand(context.Background(), cmd, opts, false)
	if err == nil || !strings.Contains(err.Error(), "v3.9.1 is available now") {
		t.Fatalf("err = %v, want a stop naming the new version", err)
	}
	if string(readT(target)) != "OLD" {
		t.Fatal("a version that was not shown was installed")
	}
}

// The Preview key signs Previews. A Stable version needs a Stable key, even though
// a Preview build embeds both.
func TestRun_PreviewKeyCannotSignAStableVersion(t *testing.T) {
	signer := baseOptions(previewServer(t, "v3.9.0", nil, nil), writeTargetBinary(t, "OLD")).ReleaseKeyringHex
	other := strings.Repeat("ab", 32)
	for _, tc := range []struct {
		name, current, keyring, tag, pin string
		wantErr                          error
		ok                               bool
	}{
		{"Stable version, Stable key", "3.9.1-preview.1", other + "," + signer, "v3.9.1", "", nil, true},
		{"Stable version, second Stable key", "3.9.1-preview.1", other + "," + strings.Repeat("cd", 32) + "," + signer, "v3.9.1", "", nil, true},
		{"Stable version, Preview key", "3.9.1-preview.1", signer + "," + other, "v3.9.1", "", ErrSignatureVerify, false},
		{"Stable version, no Stable key embedded", "3.9.1-preview.1", signer, "v3.9.1", "", ErrSignatureVerify, false},
		{"Stable version, malformed leading key", "3.9.1-preview.1", "not-hex," + signer, "v3.9.1", "", releasetrust.ErrReleaseTrustInput, false},
		{"Stable version, empty leading key", "3.9.1-preview.1", "," + signer, "v3.9.1", "", releasetrust.ErrReleaseTrustInput, false},
		{"RC version, Preview key", "3.9.1-preview.1", signer + "," + other, "v3.9.1-rc1", "v3.9.1-rc1", ErrSignatureVerify, false},
		{"RC build with single Stable key moves to Stable", "3.9.1-rc1", signer, "v3.9.1", "", nil, true},
		{"Custom non-semver version with single key moves to Stable", "custom-preview.1", signer, "v3.9.1", "", nil, true},
		{"Preview, Preview key", "3.9.1-preview.1", signer + "," + other, "v3.9.1-preview.2", "", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assets, _ := standardAssets(t, tc.tag, testGOOS)
			target := writeTargetBinary(t, "OLD")
			var rs *releaseServer
			if tc.pin != "" {
				rs = newReleaseServer(t, tc.tag, assets)
			} else {
				rs = previewServer(t, tc.tag, []release{{TagName: tc.tag}}, assets)
			}
			opts := baseOptions(rs, target)
			opts.CurrentVersion, opts.TargetVersion, opts.ReleaseKeyringHex = tc.current, tc.pin, tc.keyring
			_, err := opts.Run(context.Background())
			if tc.ok != (err == nil) || (!tc.ok && (!errors.Is(err, ErrSignatureVerify) || !errors.Is(err, tc.wantErr))) {
				t.Fatalf("err = %v, want accepted=%v err=%v", err, tc.ok, tc.wantErr)
			}
			if changed := string(readT(target)) != "OLD"; changed != tc.ok {
				t.Fatalf("binary changed=%v, want %v", changed, tc.ok)
			}
		})
	}
}

func TestFetchRelease_NamedVersionMustBeTheOneReturned(t *testing.T) {
	assets, _ := standardAssets(t, "v3.8.0", testGOOS)
	target := writeTargetBinary(t, "OLD")
	opts := baseOptions(newReleaseServer(t, "v3.8.0", assets), target)
	opts.CurrentVersion, opts.TargetVersion = "3.9.0", "v3.9.1"
	if _, err := opts.Run(context.Background()); !errors.Is(err, ErrInvalidReleaseTag) {
		t.Fatalf("err = %v, want ErrInvalidReleaseTag", err)
	}
	if string(readT(target)) != "OLD" {
		t.Fatal("another version was installed")
	}
}

// Everyone who is not on a Preview keeps asking for GitHub's latest release and is
// never shown a Preview, however new it is.
func TestCheck_OnlyPreviewBuildsReadTheList(t *testing.T) {
	list := []release{{TagName: "v9.9.9-preview.1"}}
	for _, current := range []string{
		"3.9.0", "v3.9.0", "3.9.0-rc1", "3.9.0-3-g7575dbf0", "0.0.0-dev", "3.9.0-previewer.1", "",
		"dev-preview.1", "custom-preview.1", "-preview.1", "3.9-preview.1", "01.2.3-preview.1", "vv3.9.1-preview.1",
	} {
		opts := baseOptions(previewServer(t, "v3.9.0", list, nil), writeTargetBinary(t, "OLD"))
		opts.CurrentVersion = current
		st, err := opts.Check(context.Background())
		if err != nil {
			t.Fatalf("%q: %v", current, err)
		}
		if st.LatestVersion != "v3.9.0" {
			t.Fatalf("%q was offered %q", current, st.LatestVersion)
		}
	}
}

func TestRun_PreviewInstallsTheNextPreview(t *testing.T) {
	const next = "v3.9.1-preview.2"
	assets, _ := standardAssets(t, next, testGOOS)
	target := writeTargetBinary(t, "OLD")
	opts := baseOptions(previewServer(t, "v3.9.0", []release{{TagName: next}}, assets), target)
	opts.CurrentVersion = "3.9.1-preview.1"
	st, err := opts.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !st.Applied || string(readT(target)) == "OLD" {
		t.Fatalf("the Preview was not updated: %+v", st)
	}
}

// A Stable install can't be switched to a Preview by naming it, whoever signed it.
// It is told how to install one instead, before any question, and nothing changes.
func TestStableInstallCannotBeSwitchedToAPreview(t *testing.T) {
	const preview = "v3.9.1-preview.1"
	assets, _ := standardAssets(t, preview, testGOOS)
	target := writeTargetBinary(t, "OLD")
	opts := baseOptions(newReleaseServer(t, preview, assets), target)
	opts.CurrentVersion = "3.9.0"
	opts.TargetVersion = preview
	for name, call := range map[string]func(context.Context) (*Status, error){"check": opts.Check, "run": opts.Run} {
		_, err := call(context.Background())
		if !errors.Is(err, ErrPreviewNotAllowed) || !strings.Contains(err.Error(), previewGuideURL) {
			t.Fatalf("%s: err = %v, want ErrPreviewNotAllowed with the guide", name, err)
		}
	}
	// The key is the real lock: even without the message, a Preview key signs nothing for Stable.
	keyring := strings.Repeat("ab", 32)
	opts.ReleaseKeyringHex = keyring
	if got := opts.channelKeys(opts.ReleaseKeyringHex, ed25519.PublicKeySize, preview); got != keyring {
		t.Fatalf("a Stable install trusts %q for a Preview", got)
	}
	if _, err := releasetrust.VerifyManifest(assets[releasetrust.ManifestFile], assets[releasetrust.ManifestSigFile], keyring); err == nil {
		t.Fatal("a manifest signed by another key verified")
	}
	if string(readT(target)) != "OLD" {
		t.Fatal("a refused update changed the binary")
	}
}

func TestCheck_StableRefusesPreviewReturnedAsLatest(t *testing.T) {
	opts := baseOptions(previewServer(t, "v3.9.1-preview.202612220100", nil, nil), writeTargetBinary(t, "OLD"))
	opts.CurrentVersion = "3.9.0"
	if _, err := opts.Check(context.Background()); !errors.Is(err, ErrInvalidReleaseTag) {
		t.Fatalf("err = %v, want ErrInvalidReleaseTag", err)
	}
}

func TestReleaseWorkflowIdentities_PreviewAndReleaseNeverMix(t *testing.T) {
	if got := releaseWorkflowIdentities("v3.9.1-preview.1"); !slices.Equal(got, []string{previewWorkflowIdentity}) {
		t.Fatalf("preview identities = %v", got)
	}
	for _, tag := range []string{"v3.9.1", "v3.9.1-rc1", "v3.9.1-preview.foo", "v3.9.1-preview.1-rc1", "v3.9.1-preview.01"} {
		if slices.Contains(releaseWorkflowIdentities(tag), previewWorkflowIdentity) {
			t.Fatalf("%s accepts the Preview workflow", tag)
		}
	}
}

// Someone on a Preview sees which channel each version is on, once, and is told when
// an update takes them off it. A Stable install's output has no channel words.
func TestRunCommand_NamesTheChannel(t *testing.T) {
	const next, stable = "v3.9.1-preview.2", "v3.9.1"
	for _, tc := range []struct {
		name, current, target string
		want                  []string
		stays                 bool
	}{
		{"Preview to Preview", "3.9.1-preview.1", next, []string{"3.9.1-preview.1 (Preview) to v3.9.1-preview.2 (Preview)", "Updated to v3.9.1-preview.2 (Preview)."}, true},
		{"Preview to Stable", "3.9.1-preview.1", stable, []string{"3.9.1-preview.1 (Preview) to v3.9.1 (Stable)", "This install is on Stable now"}, false},
		{"Preview to RC", "3.9.1-preview.1", "v3.9.1-rc.1", []string{"v3.9.1-rc.1 (Prerelease)"}, true},
		{"Stable to Stable", "3.9.0", stable, []string{"from 3.9.0 to v3.9.1?", "Updated to v3.9.1."}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assets, _ := standardAssets(t, tc.target, testGOOS)
			opts := baseOptions(newReleaseServer(t, tc.target, assets), writeTargetBinary(t, "OLD"))
			opts.CurrentVersion, opts.TargetVersion = tc.current, tc.target
			if tc.current != "3.9.0" && tc.target != next {
				opts.ReleaseKeyringHex = strings.Repeat("ab", 32) + "," + opts.ReleaseKeyringHex
			}
			cmd := &cobra.Command{}
			var out strings.Builder
			cmd.SetOut(&out)
			cmd.SetIn(strings.NewReader("y\n"))
			if err := runCommand(context.Background(), cmd, opts, false); err != nil {
				t.Fatalf("runCommand: %v\n%s", err, out.String())
			}
			for _, want := range tc.want {
				if !strings.Contains(out.String(), want) {
					t.Fatalf("output %q is missing %q", out.String(), want)
				}
			}
			if strings.Contains(out.String(), "on Stable now") == tc.stays {
				t.Fatalf("wrong channel message: %q", out.String())
			}
			if tc.current == "3.9.0" && (strings.Contains(out.String(), "(Stable)") || strings.Contains(out.String(), "Preview")) {
				t.Fatalf("a Stable install was shown channel words: %q", out.String())
			}
		})
	}
}

func TestPreviewRefusalJSON(t *testing.T) {
	const tag = "v3.9.1-preview.2"
	for _, current := range []string{"3.9.0", "0.0.0-dev.unknown"} {
		t.Run(current, func(t *testing.T) {
			opts := baseOptions(newReleaseServer(t, tag, nil), writeTargetBinary(t, "OLD"))
			opts.CurrentVersion, opts.TargetVersion, opts.JSON = current, tag, true
			for _, check := range []bool{false, true} {
				opts.CheckOnly = check
				cmd := &cobra.Command{}
				var out strings.Builder
				cmd.SetOut(&out)
				err := runCommand(t.Context(), cmd, opts, false)
				var got struct {
					Status
					Error string
				}
				if !errors.Is(err, ErrPreviewNotAllowed) || json.Unmarshal([]byte(out.String()), &got) != nil || got.LatestVersion != tag || got.CurrentVersion != current || got.UpdateAvailable || !strings.Contains(got.Error, previewGuideURL) {
					t.Fatalf("check=%v: err=%v, output=%q", check, err, out.String())
				}
			}
		})
	}
}

func TestPreviewCheckHint(t *testing.T) {
	for _, tc := range []struct{ latest, pin, want, hint string }{
		{"v3.9.1", "", "Latest:  v3.9.1 (Stable)", "without --check"},
		{"v3.9.0", "v3.9.0", "Target:  v3.9.0 (Stable)", "without --check"},
		{"v3.9.0", "", "Latest:  v3.9.0 (Stable)", "No newer release"},
	} {
		t.Run(tc.latest+" target="+tc.pin, func(t *testing.T) {
			var rs *releaseServer
			if tc.pin != "" {
				rs = newReleaseServer(t, tc.pin, nil)
			} else {
				rs = previewServer(t, tc.latest, []release{{TagName: tc.latest}}, nil)
			}
			opts := baseOptions(rs, writeTargetBinary(t, "OLD"))
			opts.CurrentVersion, opts.TargetVersion, opts.CheckOnly = "3.9.1-preview.1", tc.pin, true
			cmd := &cobra.Command{}
			var out strings.Builder
			cmd.SetOut(&out)
			if err := runCommand(t.Context(), cmd, opts, false); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), tc.want) || !strings.Contains(out.String(), tc.hint) || strings.Contains(out.String(), "pipelock update") || strings.Contains(out.String(), "latest release") {
				t.Fatal(out.String())
			}
		})
	}
}

// The answer is the same when the named Preview was withdrawn or GitHub is down,
// because a Stable install never asks GitHub about it.
func TestStableRefusesAPreviewWithoutAskingGitHub(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	for _, tc := range []struct {
		name  string
		check bool
		json  bool
	}{{"update", false, false}, {"check", true, false}, {"update json", false, true}, {"check json", true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			opts := baseOptions(&releaseServer{srv: srv}, writeTargetBinary(t, "OLD"))
			opts.CurrentVersion, opts.TargetVersion = "3.9.0", "v3.9.1-preview.2"
			opts.CheckOnly, opts.JSON = tc.check, tc.json
			cmd := &cobra.Command{}
			var out strings.Builder
			cmd.SetOut(&out)
			err := runCommand(t.Context(), cmd, opts, false)
			if !errors.Is(err, ErrPreviewNotAllowed) || !strings.Contains(err.Error(), previewGuideURL) {
				t.Fatalf("err = %v, want the refusal with the guide", err)
			}
			if tc.json != strings.Contains(out.String(), previewGuideURL) {
				t.Fatalf("output = %q", out.String())
			}
		})
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("made %d requests", n)
	}
}
