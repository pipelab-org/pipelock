// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package selfupdate

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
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
	}{
		"list refused":     {list, "", http.StatusInternalServerError},
		"list malformed":   {list, "{", http.StatusOK},
		"latest refused":   {latest, "", http.StatusInternalServerError},
		"latest malformed": {latest, "[", http.StatusOK},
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
			if _, err := opts.Run(context.Background()); err == nil {
				t.Fatal("a failed lookup was accepted")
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

// The prompt names one version. A Stable release that appears before the answer
// must not be installed instead, because it would end the Preview.
func TestRunCommand_InstallsTheVersionThePromptShowed(t *testing.T) {
	const shown = "v3.9.1-preview.2"
	assets, _ := standardAssets(t, shown, testGOOS)
	target := writeTargetBinary(t, "OLD")
	rs := previewServer(t, "v3.9.0", []release{{TagName: shown}}, assets)
	var asked []string
	inner := rs.srv.Config.Handler
	rs.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		if strings.HasSuffix(r.URL.Path, "/releases/tags/"+shown) {
			rel := release{TagName: shown}
			for name := range assets {
				rel.Assets = append(rel.Assets, struct {
					Name string `json:"name"`
					URL  string `json:"browser_download_url"`
				}{name, "http://" + r.Host + "/dl/" + name})
			}
			_ = json.NewEncoder(w).Encode(rel)
			return
		}
		inner.ServeHTTP(w, r)
	})
	opts := baseOptions(rs, target)
	opts.CurrentVersion = "3.9.1-preview.1"
	opts.AssumeYes = false
	cmd := Cmd()
	cmd.SetIn(strings.NewReader("y\n"))
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	if err := runCommand(context.Background(), cmd, opts, false); err != nil {
		t.Fatalf("update: %v", err)
	}
	if string(readT(target)) == "OLD" {
		t.Fatal("nothing was installed")
	}
	if !slices.ContainsFunc(asked, func(p string) bool { return strings.HasSuffix(p, "/releases/tags/"+shown) }) {
		t.Fatalf("the shown version was not the one requested: %v", asked)
	}
}

// Everyone who is not on a Preview keeps asking for GitHub's latest release and is
// never shown a Preview, however new it is.
func TestCheck_OnlyPreviewBuildsReadTheList(t *testing.T) {
	list := []release{{TagName: "v9.9.9-preview.1"}}
	for _, current := range []string{"3.9.0", "v3.9.0", "3.9.0-rc1", "3.9.0-3-g7575dbf0", "0.0.0-dev", "3.9.0-previewer.1", ""} {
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

// A Stable build trusts only the Stable key, so a Preview signed by its own key is
// refused even when it is named, and nothing on disk changes.
func TestRun_StableRefusesAPreviewSignedByAnotherKey(t *testing.T) {
	const preview = "v3.9.1-preview.1"
	assets, _ := standardAssets(t, preview, testGOOS)
	target := writeTargetBinary(t, "OLD")
	opts := baseOptions(newReleaseServer(t, preview, assets), target)
	opts.CurrentVersion = "3.9.0"
	opts.TargetVersion = preview
	opts.ReleaseKeyringHex = strings.Repeat("ab", 32)
	if _, err := opts.Run(context.Background()); !errors.Is(err, ErrSignatureVerify) {
		t.Fatalf("err = %v, want ErrSignatureVerify", err)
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
