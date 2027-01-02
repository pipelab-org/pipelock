// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package workspacediff

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// readOnlyDir creates dir and then drops its write bits. Cleanup restores the
// mode the directory was created with (not a literal) so TempDir can remove it.
func readOnlyDir(t *testing.T, dir string) string {
	t.Helper()
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	orig := info.Mode().Perm()
	if err := os.Chmod(dir, orig&^0o222); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, orig) })
	probe, err := os.CreateTemp(dir, ".permission-probe-*")
	if err == nil {
		if err := probe.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(probe.Name()); err != nil {
			t.Fatal(err)
		}
		t.Skip("directory write permission is not enforced here")
	}
	if !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("probe read-only directory: %v", err)
	}
	return dir
}

func TestSignRejectsMalformedInputs(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("capsule"))
	goodDigest := hex.EncodeToString(sum[:])
	sts := []Statement{{Root: "/workspace"}}
	tests := []struct {
		name    string
		sts     []Statement
		capsule string
		want    string // empty means success expected
	}{
		{name: "valid inputs sign", sts: sts, capsule: goodDigest},
		{name: "digest-length non-hex capsule", sts: sts, capsule: strings.Repeat("z", sha256.Size*2), want: "not valid hex"},
		{name: "no statements", sts: nil, capsule: goodDigest, want: "at least one workspace statement"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signed, err := Sign(tt.sts, tt.capsule, priv)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("Sign: %v", err)
				}
				if vErr := Verify(signed, pub); vErr != nil {
					t.Fatalf("Verify(Sign output): %v", vErr)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Sign error = %v, want %q", err, tt.want)
			}
			if signed.Signature != "" {
				t.Fatalf("Sign returned a signature alongside error %v", err)
			}
		})
	}
}

func TestWriteJSONFailsClosedOnUnwritableDestination(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("capsule"))
	signed, err := Sign([]Statement{{Root: "/workspace"}}, hex.EncodeToString(sum[:]), priv)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		setup func(t *testing.T) string
		want  string // empty means success expected
		is    func(error) bool
		left  []string // exact directory entries expected after a failure
	}{
		{name: "writable directory succeeds", setup: func(t *testing.T) string { return t.TempDir() }},
		{
			name: "destination occupied by a directory", setup: func(t *testing.T) string {
				dir := t.TempDir()
				blocker := filepath.Join(dir, "workspace-change-statement.json")
				if err := os.MkdirAll(filepath.Join(blocker, "child"), 0o750); err != nil {
					t.Fatal(err)
				}
				return dir
			}, want: "renaming to target", is: func(err error) bool { var le *os.LinkError; return errors.As(err, &le) },
			left: []string{"workspace-change-statement.json"},
		},
		{name: "read-only output directory", setup: func(t *testing.T) string {
			if runtime.GOOS == "windows" || os.Geteuid() == 0 {
				t.Skip("directory write permission is not enforced here")
			}
			return readOnlyDir(t, filepath.Join(t.TempDir(), "ro"))
		}, want: "creating temp file", is: func(err error) bool { return errors.Is(err, fs.ErrPermission) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := tt.setup(t)
			path, err := WriteJSON(dir, signed)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("WriteJSON: %v", err)
				}
				data, readErr := os.ReadFile(filepath.Clean(path))
				if readErr != nil {
					t.Fatalf("read written statement: %v", readErr)
				}
				var back SignedStatement
				if jErr := json.Unmarshal(data, &back); jErr != nil {
					t.Fatalf("written statement is not JSON: %v", jErr)
				}
				if vErr := Verify(back, pub); vErr != nil {
					t.Fatalf("written statement does not verify: %v", vErr)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("WriteJSON error = %v, want %q", err, tt.want)
			}
			if path != "" {
				t.Fatalf("WriteJSON returned path %q alongside error", path)
			}
			if !tt.is(err) {
				t.Fatalf("WriteJSON error %v does not carry the expected cause", err)
			}
			entries, dirErr := os.ReadDir(dir)
			if dirErr != nil {
				t.Fatal(dirErr)
			}
			names := make([]string, 0, len(entries))
			for _, e := range entries {
				names = append(names, e.Name())
			}
			if strings.Join(names, ",") != strings.Join(tt.left, ",") {
				t.Fatalf("directory after failed write = %v, want exactly %v", names, tt.left)
			}
		})
	}
}

// A cap of math.MaxInt64 must not overflow the extra byte that detects an
// oversize file: a zero-length read would digest every file as empty and report
// an edited control path as unchanged.
func TestHashFileSafeMaximumCapDigestsContent(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	var digests []string
	for _, content := range []string{"first", "second"} {
		writeFile(t, filepath.Join(dir, "file"), content)
		info, err := os.Lstat(filepath.Join(dir, "file"))
		if err != nil {
			t.Fatal(err)
		}
		dev, ino, haveIDs := statIDs(info)
		digest, oversize, err := hashFileSafe(snapshotFile{
			root: root, relPath: "file", path: filepath.Join(dir, "file"), dev: dev, ino: ino, haveIDs: haveIDs,
		}, math.MaxInt64)
		if err != nil || oversize {
			t.Fatalf("hashFileSafe(%q) = oversize:%t err:%v", content, oversize, err)
		}
		sum := sha256.Sum256([]byte(content))
		if want := hex.EncodeToString(sum[:]); digest != want {
			t.Fatalf("hashFileSafe(%q) digest = %s, want %s", content, digest, want)
		}
		digests = append(digests, digest)
	}
	if digests[0] == digests[1] {
		t.Fatal("different contents must not share a digest")
	}
}

func TestControlSurfaceMaximumCapReportsEdit(t *testing.T) {
	root := t.TempDir()
	writeControlFixture(t, root, ".mcp.json", "{}")
	before, err := SnapshotControlSurface(root, math.MaxInt64, DefaultControlSurfaceBudget())
	if err != nil {
		t.Fatal(err)
	}
	writeControlFixture(t, root, ".mcp.json", `{"servers":{}}`)
	after, err := SnapshotControlSurface(root, math.MaxInt64, DefaultControlSurfaceBudget())
	if err != nil {
		t.Fatal(err)
	}
	diff, err := DiffControlSurface(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if !diff.Changed || len(diff.Modified) != 1 || diff.Modified[0] != ".mcp.json" {
		t.Fatalf("an edit under the maximum cap must be reported, got %+v", diff)
	}
}
