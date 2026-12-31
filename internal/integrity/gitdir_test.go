// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package integrity

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// gitRunner runs the installed Git with no user configuration and no
// background maintenance, which would change a fixture during a test.
func gitRunner(t *testing.T) func(dir string, args ...string) {
	t.Helper()
	bin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("Git is required to produce real repository metadata")
	}
	home := t.TempDir()
	return func(dir string, args ...string) {
		t.Helper()
		args = append([]string{"-c", "gc.auto=0", "-c", "maintenance.auto=false"}, args...)
		cmd := exec.CommandContext(t.Context(), bin, args...) // #nosec G204 -- Git and its arguments are chosen by the test.
		cmd.Dir = dir
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"), "SYSTEMROOT=" + os.Getenv("SYSTEMROOT"),
			"HOME=" + home, "XDG_CONFIG_HOME=" + home,
			"GIT_ALLOW_PROTOCOL=file", "GIT_TERMINAL_PROMPT=0",
			"GIT_AUTHOR_NAME=Example Developer", "GIT_AUTHOR_EMAIL=dev@example.test",
			"GIT_COMMITTER_NAME=Example Developer", "GIT_COMMITTER_EMAIL=dev@example.test",
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
}

// fakeGitDir writes the smallest directory with Git's layout.
func fakeGitDir(t *testing.T, root, rel string) {
	t.Helper()
	mkdirAll(t, root, rel+"/objects/pack")
	mkdirAll(t, root, rel+"/refs/heads")
	writeFile(t, root, rel+"/HEAD", "ref: refs/heads/main\n")
	writeFile(t, root, rel+"/config", "[core]\n")
}

func mustGenerate(t *testing.T, dir string, excludes ...string) *Manifest {
	t.Helper()
	m, err := Generate(dir, excludes)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func remove(t *testing.T, dir, rel string) {
	t.Helper()
	if err := os.Remove(filepath.Join(dir, filepath.FromSlash(rel))); err != nil {
		t.Fatal(err)
	}
}

// changes lists violations as "type path", sorted.
func changes(t *testing.T, dir string, m *Manifest) []string {
	t.Helper()
	violations, err := Check(dir, m)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(violations))
	for _, v := range violations {
		got = append(got, string(v.Type)+" "+v.Path)
	}
	slices.Sort(got)
	return got
}

func wantChanges(t *testing.T, dir string, m *Manifest, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := changes(t, dir, m); !slices.Equal(got, want) {
		t.Fatalf("violations:\n got %q\nwant %q", got, want)
	}
}

func TestGitControlFilesAreChecked(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, dir string)
		want   []string
	}{
		{"hook added", func(t *testing.T, dir string) {
			mkdirAll(t, dir, ".git/hooks")
			writeFile(t, dir, ".git/hooks/pre-commit", "x")
		}, []string{"added .git/hooks/pre-commit"}},
		{"config changed", func(t *testing.T, dir string) {
			writeFile(t, dir, ".git/config", "[alias]\n")
		}, []string{"modified .git/config"}},
		{"config removed", func(t *testing.T, dir string) {
			remove(t, dir, ".git/config")
		}, []string{"removed .git/config"}},
		{"attributes added", func(t *testing.T, dir string) {
			mkdirAll(t, dir, ".git/info")
			writeFile(t, dir, ".git/info/attributes", "x")
		}, []string{"added .git/info/attributes"}},
		{"alternates added", func(t *testing.T, dir string) {
			mkdirAll(t, dir, ".git/objects/info")
			writeFile(t, dir, ".git/objects/info/alternates", "x")
		}, []string{"added .git/objects/info/alternates"}},
		{"replacement ref added", func(t *testing.T, dir string) {
			mkdirAll(t, dir, ".git/refs/replace")
			writeFile(t, dir, ".git/refs/replace/0", "x")
		}, []string{"added .git/refs/replace/0"}},
		{"replacement ref added, other letter case", func(t *testing.T, dir string) {
			mkdirAll(t, dir, ".git/refs/Replace")
			writeFile(t, dir, ".git/refs/Replace/0", "x")
		}, []string{"added .git/refs/Replace/0"}},
		{"ref directory with an ignorable character", func(t *testing.T, dir string) {
			mkdirAll(t, dir, ".git/refs/repl\u200cace")
			writeFile(t, dir, ".git/refs/repl\u200cace/0", "x")
		}, []string{"added .git/refs/repl\u200cace/0"}},
		{"packed ref added", func(t *testing.T, dir string) {
			writeFile(t, dir, ".git/packed-refs", "0 refs/heads/main\n")
		}, nil},
		{"packed replacement ref added", func(t *testing.T, dir string) {
			writeFile(t, dir, ".git/packed-refs", "0 refs/heads/main\n0\trefs/replace/0\n")
		}, []string{"added .git/packed-refs"}},
		{"recorded resolution added", func(t *testing.T, dir string) {
			mkdirAll(t, dir, ".git/rr-cache/0")
			writeFile(t, dir, ".git/rr-cache/0/postimage", "x")
		}, []string{"added .git/rr-cache/0/postimage"}},
		{"unknown file in objects", func(t *testing.T, dir string) {
			writeFile(t, dir, ".git/objects/other", "x")
		}, []string{"added .git/objects/other"}},
		{"file named like the monitor socket", func(t *testing.T, dir string) {
			writeFile(t, dir, ".git/fsmonitor--daemon.ipc", "x")
		}, []string{"added .git/fsmonitor--daemon.ipc"}},
		{"new Git directory", func(t *testing.T, dir string) {
			fakeGitDir(t, dir, "sub/.git")
		}, []string{"added sub/.git", "added sub/.git/config"}},
		{"new directory only named like one", func(t *testing.T, dir string) {
			mkdirAll(t, dir, "sub/.git/refs")
			writeFile(t, dir, "sub/.git/refs/x", "x")
		}, []string{"added sub/.git/refs/x"}},
		{"new linked-worktree directory", func(t *testing.T, dir string) {
			mkdirAll(t, dir, ".git/worktrees/w/refs")
			writeFile(t, dir, ".git/worktrees/w/HEAD", "x")
			writeFile(t, dir, ".git/worktrees/w/commondir", "../..")
			writeFile(t, dir, ".git/worktrees/w/refs/x", "x")
		}, []string{"added .git/worktrees/w", "added .git/worktrees/w/commondir"}},
		{"new directory in place of a worktree", func(t *testing.T, dir string) {
			mkdirAll(t, dir, ".git/worktrees/w/refs")
			writeFile(t, dir, ".git/worktrees/w/refs/x", "x")
		}, []string{"added .git/worktrees/w/refs/x"}},
		{"new submodule directory", func(t *testing.T, dir string) {
			fakeGitDir(t, dir, ".git/modules/a/b")
		}, []string{"added .git/modules/a/b", "added .git/modules/a/b/config"}},
		{"layout lost", func(t *testing.T, dir string) {
			remove(t, dir, ".git/HEAD")
			writeFile(t, dir, ".git/refs/heads/x", "x")
		}, []string{"removed .git", "added .git/refs/heads/x"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			mkdirAll(t, dir, "sub")
			writeFile(t, dir, "sub/a.txt", "a")
			fakeGitDir(t, dir, ".git")
			m := mustGenerate(t, dir)
			wantChanges(t, dir, m)
			tc.change(t, dir)
			wantChanges(t, dir, m, tc.want...)
			// Accepting the change gives a clean baseline again.
			wantChanges(t, dir, mustGenerate(t, dir))
		})
	}
}

func TestGitChangingDataMustBeOrdinaryFiles(t *testing.T) {
	dir := t.TempDir()
	fakeGitDir(t, dir, ".git")
	m := mustGenerate(t, dir)
	if err := os.Symlink("config", filepath.Join(dir, ".git", "index")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	wantChanges(t, dir, m, "added .git/index")
}

func TestManifestNamesAreOrdinaryElsewhere(t *testing.T) {
	dir := t.TempDir()
	mkdirAll(t, dir, "sub")
	writeFile(t, dir, "a.txt", "a")
	m := mustGenerate(t, dir)
	writeFile(t, dir, "sub/"+DefaultManifestFile, "x")
	writeFile(t, dir, "sub/"+DefaultManifestFile+".sig", "x")
	// Even the omitted path is only omitted as a file.
	mkdirAll(t, dir, DefaultManifestFile)
	writeFile(t, dir, DefaultManifestFile+"/x", "x")
	violations, err := Check(dir, m, DefaultManifestFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(violations) != 3 {
		t.Fatalf("got %+v, want three added files", violations)
	}
}

func TestOldManifestReportsWhatItSkipped(t *testing.T) {
	for version := 1; version < ManifestVersion; version++ {
		dir := t.TempDir()
		writeFile(t, dir, "a.txt", "a")
		m := mustGenerate(t, dir)
		m.Version = version

		result, err := Inspect(dir, m)
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Violations) != 0 || result.PredatesCoverage {
			t.Fatalf("version %d without Git: %+v", version, result)
		}
		writeFile(t, dir, "b.txt", "b")
		if result, err = Inspect(dir, m); err != nil || len(result.Violations) != 1 || result.PredatesCoverage {
			t.Fatalf("version %d, unrelated change: %+v, %v", version, result, err)
		}
		remove(t, dir, "b.txt")

		fakeGitDir(t, dir, ".git")
		writeFile(t, dir, ".git/objects/pack/pack-0.pack", "large")
		if result, err = Inspect(dir, m); err != nil {
			t.Fatal(err)
		}
		if !result.PredatesCoverage {
			t.Errorf("version %d: not marked as predating Git coverage", version)
		}
		// Object data is neither hashed nor listed, but the result isn't clean.
		wantChanges(t, dir, m, "added .git", "added .git/config")
	}
}

func TestNotChecked(t *testing.T) {
	outside := t.TempDir()
	dir := t.TempDir()
	fakeGitDir(t, dir, ".git")
	fakeGitDir(t, dir, ".git/modules/in")
	mkdirAll(t, dir, "in")
	writeFile(t, dir, "in/.git", "gitdir: ../.git/modules/in\n")
	mkdirAll(t, dir, "out")
	writeFile(t, dir, "out/.git", "gitdir: "+outside+"\n")
	mkdirAll(t, dir, "other")
	writeFile(t, dir, "other/.git", "not a pointer\n")
	m := mustGenerate(t, dir, "*.log")

	result, err := Inspect(dir, m)
	if err != nil {
		t.Fatal(err)
	}
	want := []Unchecked{
		{".git", UncheckedGitData},
		{".git/modules/in", UncheckedGitData},
		{"out/.git", UncheckedExternalGitDir},
		{"*.log", UncheckedExclude},
	}
	if len(result.Violations) != 0 || !slices.Equal(result.NotChecked, want) {
		t.Fatalf("got %+v, want not checked %+v", result, want)
	}
	writeFile(t, dir, "out/.git", "gitdir: "+dir+"/.git\n")
	wantChanges(t, dir, m, "modified out/.git")
}

func TestPackedReplaceRefAcrossReads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "packed-refs")
	const ref = "refs/replace/0"
	for before := 64<<10 - len(ref); before <= 64<<10; before++ {
		for body, want := range map[string]bool{ref: true, "refs/heads/xx": false} {
			if err := os.WriteFile(path, []byte(strings.Repeat("x", before)+body), 0o600); err != nil {
				t.Fatal(err)
			}
			if got := mayHoldReplaceRef(path); got != want {
				t.Fatalf("%q after %d bytes: %v", body, before, got)
			}
		}
	}
	if !mayHoldReplaceRef(path + "-missing") {
		t.Fatal("a file that can't be read was treated as harmless")
	}
}

// Git resolves a link before the ".." after it. So must the search for where a
// ".git" file leads, or an outside Git directory goes unmentioned.
func TestGitPointerThroughLink(t *testing.T) {
	outside, dir := t.TempDir(), t.TempDir()
	mkdirAll(t, outside, "inner")
	mkdirAll(t, dir, "a")
	if err := os.Symlink(filepath.Join(outside, "inner"), filepath.Join(dir, "link")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if runtime.GOOS == "windows" {
		t.Skip("Windows resolves \"..\" before links")
	}
	for pointer, want := range map[string]int{
		"../link/..":                            1,
		"../missing":                            1,
		"..":                                    0,
		strings.Repeat("x", maxGitPointerBytes): 1,
	} {
		writeFile(t, dir, "a/.git", "gitdir: "+pointer+"\n")
		result, err := Inspect(dir, mustGenerate(t, dir))
		if err != nil {
			t.Fatal(err)
		}
		if len(result.NotChecked) != want {
			t.Errorf("pointer %.20q: not checked = %+v", pointer, result.NotChecked)
		}
	}
}

func TestLinkedGitDirectoryOutsideIsNotChecked(t *testing.T) {
	outside, dir := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, ".git")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	result, err := Inspect(dir, mustGenerate(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	if want := []Unchecked{{".git", UncheckedExternalGitDir}}; !slices.Equal(result.NotChecked, want) {
		t.Fatalf("not checked = %+v, want %+v", result.NotChecked, want)
	}
}

func TestLinkedGitPointerFileInsideWorkspace(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside-git")
	dir := filepath.Join(base, "ws")
	mkdirAll(t, outside, "objects")
	mkdirAll(t, dir, "sub")
	mkdirAll(t, dir, "inside-git")
	if err := os.Symlink("sub/ptr", filepath.Join(dir, ".git")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	for _, tc := range []struct {
		name string
		body string
		want []Unchecked
	}{
		{"absolute outside", "gitdir: " + outside + "\n", []Unchecked{{".git", UncheckedExternalGitDir}}},
		{"relative to .git dir outside", "gitdir: ../outside-git\n", []Unchecked{{".git", UncheckedExternalGitDir}}},
		{"empty target", "gitdir: \n", []Unchecked{{".git", UncheckedExternalGitDir}}},
		{"missing target", "gitdir: ./missing\n", []Unchecked{{".git", UncheckedExternalGitDir}}},
		{"inside workspace", "gitdir: inside-git\n", []Unchecked{}},
		{"not a pointer", "plain text\n", []Unchecked{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeFile(t, dir, "sub/ptr", tc.body)
			result, err := Inspect(dir, mustGenerate(t, dir))
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(result.NotChecked, tc.want) {
				t.Fatalf("not checked = %+v, want %+v", result.NotChecked, tc.want)
			}
		})
	}
}

func TestExcludingGitDirectories(t *testing.T) {
	dir := t.TempDir()
	fakeGitDir(t, dir, ".git")
	mkdirAll(t, dir, "sub")
	fakeGitDir(t, dir, "sub/.git")
	for _, tc := range []struct {
		pattern string
		want    []string
	}{
		{".git", nil},
		{".git/**", []string{"sub/.git"}},
	} {
		if err := ValidateNewExcludes([]string{tc.pattern}); err != nil {
			t.Fatal(err)
		}
		if m := mustGenerate(t, dir, tc.pattern); !slices.Equal(m.GitDirs, tc.want) {
			t.Errorf("exclude %q left Git directories %q, want %q", tc.pattern, m.GitDirs, tc.want)
		}
	}
	if err := ValidateNewExcludes([]string{"**/.git/**"}); err == nil {
		t.Error("a pattern that matches nothing was accepted")
	}
	if err := ValidateNewExcludes([]string{"["}); err == nil {
		t.Error("a malformed pattern was accepted")
	}
}

// TestOrdinaryGitUseStaysClean runs real Git, so a Git version that starts
// rewriting another file fails here.
func TestOrdinaryGitUseStaysClean(t *testing.T) {
	git := gitRunner(t)
	base := t.TempDir()
	up, library, work := filepath.Join(base, "up"), filepath.Join(base, "library"), filepath.Join(base, "work")
	for _, repo := range []string{up, library} {
		git(base, "init", "-q", "-b", "main", repo)
		writeFile(t, repo, "a.txt", "a")
		git(repo, "add", ".")
		git(repo, "commit", "-qm", "first")
	}
	git(base, "clone", "-q", up, work)
	git(work, "submodule", "--quiet", "add", library, "library")
	git(work, "commit", "-qm", "add library")
	git(work, "worktree", "add", "-q", "-b", "side", "tree")

	m := mustGenerate(t, work)
	want := []string{".git", ".git/modules/library", ".git/worktrees/tree"}
	if !slices.Equal(m.GitDirs, want) {
		t.Fatalf("Git directories = %q, want %q", m.GitDirs, want)
	}
	wantChanges(t, work, m)

	commit := func(t *testing.T, dir string) {
		t.Helper()
		writeFile(t, dir, "scratch.txt", "s")
		git(dir, "add", "scratch.txt")
		git(dir, "commit", "-qm", "scratch")
		git(dir, "rm", "-q", "scratch.txt")
		git(dir, "commit", "-qm", "drop scratch")
	}
	for _, step := range []struct {
		name string
		run  func(t *testing.T)
	}{
		{"status", func(*testing.T) { git(work, "status") }},
		{"commit", func(t *testing.T) { commit(t, work) }},
		{"commit in worktree", func(t *testing.T) { commit(t, filepath.Join(work, "tree")) }},
		{"commit in submodule", func(t *testing.T) { commit(t, filepath.Join(work, "library")) }},
		{"branch and tag", func(*testing.T) { git(work, "branch", "other"); git(work, "tag", "v1") }},
		{"fetch", func(t *testing.T) { commit(t, up); git(work, "fetch", "-q") }},
		{"merge", func(*testing.T) { git(work, "merge", "-q", "-m", "merge", "origin/main") }},
		{"stash", func(t *testing.T) {
			writeFile(t, work, "a.txt", "changed")
			git(work, "stash", "-q")
			git(work, "stash", "drop", "-q")
		}},
		{"gc", func(*testing.T) { git(work, "gc", "-q") }},
		{"shallow fetch", func(*testing.T) { git(work, "fetch", "-q", "--depth=1", "file://"+filepath.ToSlash(up), "main") }},
	} {
		t.Run(step.name, func(t *testing.T) {
			step.run(t)
			wantChanges(t, work, m)
		})
	}

	// The same repository still reports what matters, loose or packed.
	git(work, "replace", "HEAD", "HEAD~1")
	if got := changes(t, work, m); len(got) != 1 || !strings.HasPrefix(got[0], "added .git/refs/replace/") {
		t.Fatalf("replacement ref: %q", got)
	}
	git(work, "pack-refs", "--all")
	wantChanges(t, work, m, "added .git/packed-refs")
	git(work, "replace", "-d", "HEAD")
	wantChanges(t, work, m)
	git(work, "config", "core.hooksPath", "elsewhere")
	wantChanges(t, work, m, "modified .git/config")
}

func TestOnceSkipped(t *testing.T) {
	for path, want := range map[string]bool{
		".git":                              true,
		"a/.git/x":                          true,
		DefaultManifestFile + "/x":          true,
		"a/" + DefaultManifestFile + ".sig": true,
		".github/x":                         false,
		"integrity-manifest.json":           false,
	} {
		if got := onceSkipped(path); got != want {
			t.Errorf("onceSkipped(%q) = %v", path, got)
		}
	}
}
