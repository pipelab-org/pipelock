//go:build ignore

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

// Select added or changed top-level tests from two Git revisions, and with
// --include-impacted also select bounded intra-package tests impacted by
// non-test implementation or test-helper edits. Uses go/parser rather than
// diff hunks so body-only edits and multiline declarations have the same
// meaning, and comment/whitespace-only edits select nothing.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/build"
	"go/format"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	reasonTestMain  = "testmain_impact"
	reasonInit      = "init_impact"
	reasonHelper    = "helper_impact"
	reasonImpl      = "impl_impact"
	reasonCompanion = "companion_impact"
)

type test struct {
	File    string `json:"file"`
	Package string `json:"package"`
	Name    string `json:"name"`
	// New is false when the package already declared this test name at the
	// base for the same build variant, even in another file. The runner
	// measures packages with new tests first, since no weight exists for them.
	New     bool            `json:"new"`
	Source  string          `json:"-"`
	ident   string          `json:"-"`
	pkgName string          `json:"-"`
	refs    map[string]bool `json:"-"`
}

type impactedTest struct {
	File     string `json:"file"`
	Package  string `json:"package"`
	Name     string `json:"name"`
	New      bool   `json:"new"`
	Reason   string `json:"reason"`
	priority int
	hops     int
	sameFile bool
}

type truncation struct {
	Package         string `json:"package"`
	Reason          string `json:"reason"`
	TotalCandidates int    `json:"total_candidates"`
	Selected        int    `json:"selected"`
}

type impactedResult struct {
	Direct    []test         `json:"direct"`
	Impacted  []impactedTest `json:"impacted"`
	Truncated []truncation   `json:"truncated"`
}

type impactLimits struct {
	maxPerPackage int
	maxPackages   int
	maxTotal      int
}

type declRecord struct {
	file           string
	pkgName        string
	kind           string
	symbol         string
	source         string
	isTestFile     bool
	isFuncOrMethod bool
	refs           map[string]bool
}

type dirSnapshot struct {
	tests     map[string]test       // key: file/pkg/name
	decls     map[string]declRecord // key: isTest|pkg|kind|declKey
	initSrcs  map[string][]string   // key: isTest|pkg -> sorted formatted init bodies
	testMain  map[string]string     // key: pkg -> formatted TestMain body
	implDecls []declRecord          // all top-level decls in built non-test .go files
	testDecls []declRecord          // all non-Test* decls in built *_test.go files
	allTests  []test                // all built Test* funcs in this dir
}

func git(args ...string) ([]byte, error) {
	cmd := exec.Command("git", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %v: %w: %s", args, err, stderr.String())
	}
	return out, nil
}

// buildCtx is the variant being measured: the runner's GOOS/GOARCH and cgo
// setting plus the race tag and any --tags, as go test -race -tags would use.
var buildCtx = build.Default

// builds reports whether buildCtx compiles file at a revision. MatchFile applies
// both //go:build lines and _GOOS/_GOARCH file-name suffixes; OpenFile serves
// the blob so no checkout of ref is needed.
func builds(file string, source []byte) (bool, error) {
	ctx := buildCtx
	ctx.OpenFile = func(string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(source)), nil }
	return ctx.MatchFile(path.Dir(file), path.Base(file))
}

// Match cmd/go/internal/load's isTestFunc shape: *T or *something.T.
// The compiler resolves aliases; TestMain(*testing.M) isn't a runnable test.
func isTest(fn *ast.FuncDecl) bool {
	if fn.Recv != nil || fn.Body == nil || !strings.HasPrefix(fn.Name.Name, "Test") ||
		fn.Type.TypeParams != nil || fn.Type.Results != nil && len(fn.Type.Results.List) > 0 || len(fn.Type.Params.List) != 1 {
		return false
	}
	param := fn.Type.Params.List[0]
	if len(param.Names) > 1 {
		return false
	}
	ptr, ok := param.Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	if name, ok := ptr.X.(*ast.Ident); ok && name.Name == "T" {
		return true
	}
	if sel, ok := ptr.X.(*ast.SelectorExpr); ok && sel.Sel.Name == "T" {
		return true
	}
	return false
}

func isValidTestName(name string) bool {
	tail := strings.TrimPrefix(name, "Test")
	first, _ := utf8.DecodeRuneInString(tail)
	// cmd/go's test-name rule: Test followed by a non-lowercase rune.
	return tail == "" || !unicode.IsLower(first)
}

func goSource(file string) bool {
	if !strings.HasSuffix(file, ".go") || strings.HasPrefix(path.Base(file), "_") || strings.HasPrefix(path.Base(file), ".") {
		return false
	}
	for _, part := range strings.Split(path.Dir(file), "/") {
		if part == "testdata" || part == "vendor" || (strings.HasPrefix(part, ".") && part != ".") || strings.HasPrefix(part, "_") {
			return false
		}
	}
	return true
}

// cmd/go ignores dot/underscore directories and testdata during ./... walks.
func testSource(file string) bool {
	return strings.HasSuffix(file, "_test.go") && goSource(file)
}

func listTree(ref string) (files []string, nestedMods map[string]bool, err error) {
	tree, err := git("ls-tree", "-r", "--name-only", "-z", ref)
	if err != nil {
		return nil, nil, err
	}
	nestedMods = make(map[string]bool)
	for _, entry := range strings.Split(string(tree), "\x00") {
		if entry == "" {
			continue
		}
		files = append(files, entry)
		if path.Base(entry) == "go.mod" {
			dir := path.Dir(entry)
			if dir != "." {
				nestedMods[dir] = true
			}
		}
	}
	return files, nestedMods, nil
}

func inNestedModule(file string, nestedMods map[string]bool) bool {
	if len(nestedMods) == 0 {
		return false
	}
	dir := path.Dir(file)
	for {
		if nestedMods[dir] {
			return true
		}
		if dir == "." || dir == "/" {
			return false
		}
		next := path.Dir(dir)
		if next == dir {
			return false
		}
		dir = next
	}
}

func collectRefs(node ast.Node) map[string]bool {
	refs := make(map[string]bool)
	ast.Inspect(node, func(n ast.Node) bool {
		if ident, ok := n.(*ast.Ident); ok && ident.Name != "_" {
			refs[ident.Name] = true
		}
		return true
	})
	return refs
}

func recvTypeName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return ""
	}
	expr := fn.Recv.List[0].Type
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		if id, ok := t.X.(*ast.Ident); ok {
			return id.Name
		}
	case *ast.IndexListExpr:
		if id, ok := t.X.(*ast.Ident); ok {
			return id.Name
		}
	}
	return ""
}

func formatAST(fset *token.FileSet, node any) (string, error) {
	var buf bytes.Buffer
	if err := format.Node(&buf, fset, node); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func snapshotDir(ref string, files []string) (*dirSnapshot, error) {
	snap := &dirSnapshot{
		tests:    make(map[string]test),
		decls:    make(map[string]declRecord),
		initSrcs: make(map[string][]string),
		testMain: make(map[string]string),
	}
	sortedFiles := append([]string(nil), files...)
	sort.Strings(sortedFiles)
	for _, file := range sortedFiles {
		source, err := git("show", ref+":"+file)
		if err != nil {
			return nil, err
		}
		// A file this variant doesn't build declares nothing for it, at the base
		// as at the head, so a name only another platform declared stays new.
		if ok, err := builds(file, source); err != nil {
			return nil, fmt.Errorf("build constraints %s:%s: %w", ref, file, err)
		} else if !ok {
			continue
		}
		fset := token.NewFileSet()
		parsed, err := parser.ParseFile(fset, file, source, 0)
		if err != nil {
			return nil, fmt.Errorf("parse %s:%s: %w", ref, file, err)
		}
		isTestFile := strings.HasSuffix(file, "_test.go")
		pkgName := parsed.Name.Name
		sideTag := "impl"
		if isTestFile {
			sideTag = "test"
		}
		for _, decl := range parsed.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				formatted, err := formatAST(fset, d)
				if err != nil {
					return nil, err
				}
				if isTestFile && isTest(d) && isValidTestName(d.Name.Name) {
					item := test{
						File:    file,
						Package: "./" + path.Dir(file),
						Name:    d.Name.Name,
						Source:  formatted,
						ident:   path.Dir(file) + "/" + pkgName + "/" + d.Name.Name,
						pkgName: pkgName,
						refs:    collectRefs(d),
					}
					key := file + "/" + pkgName + "/" + d.Name.Name
					snap.tests[key] = item
					snap.allTests = append(snap.allTests, item)
					continue
				}
				if d.Recv == nil && d.Name.Name == "init" {
					initKey := sideTag + "|" + pkgName
					snap.initSrcs[initKey] = append(snap.initSrcs[initKey], formatted)
					continue
				}
				if isTestFile && d.Recv == nil && d.Name.Name == "TestMain" {
					snap.testMain[pkgName] = formatted
					continue
				}
				recv := recvTypeName(d)
				declKey := d.Name.Name
				if recv != "" {
					declKey = recv + "." + d.Name.Name
				}
				rec := declRecord{
					file:           file,
					pkgName:        pkgName,
					kind:           "func",
					symbol:         d.Name.Name,
					source:         formatted,
					isTestFile:     isTestFile,
					isFuncOrMethod: true,
					refs:           collectRefs(d),
				}
				if isTestFile {
					snap.testDecls = append(snap.testDecls, rec)
				} else {
					snap.implDecls = append(snap.implDecls, rec)
				}
				snap.decls[sideTag+"|"+pkgName+"|func|"+declKey] = rec
			case *ast.GenDecl:
				if d.Tok == token.IMPORT {
					continue
				}
				genFormatted := ""
				usesIota := d.Tok == token.CONST && collectRefs(d)["iota"]
				if usesIota {
					var err error
					genFormatted, err = formatAST(fset, d)
					if err != nil {
						return nil, err
					}
				}
				var (
					lastConstType   ast.Expr
					lastConstValues []ast.Expr
				)
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if s.Name.Name == "_" {
							continue
						}
						formatted, err := formatAST(fset, s)
						if err != nil {
							return nil, err
						}
						rec := declRecord{
							file:       file,
							pkgName:    pkgName,
							kind:       "type",
							symbol:     s.Name.Name,
							source:     formatted,
							isTestFile: isTestFile,
							refs:       collectRefs(s),
						}
						if isTestFile {
							snap.testDecls = append(snap.testDecls, rec)
						} else {
							snap.implDecls = append(snap.implDecls, rec)
						}
						snap.decls[sideTag+"|"+pkgName+"|type|"+s.Name.Name] = rec
					case *ast.ValueSpec:
						effectiveSpec := s
						if d.Tok == token.CONST {
							if len(s.Values) > 0 {
								lastConstType = s.Type
								lastConstValues = s.Values
							} else if len(lastConstValues) > 0 {
								// In Go const blocks, an omitted expression inherits
								// the preceding spec's type and expression list.
								effectiveSpec = &ast.ValueSpec{
									Names:  s.Names,
									Type:   lastConstType,
									Values: lastConstValues,
								}
							}
						}
						formatted := genFormatted
						if !usesIota {
							var err error
							formatted, err = formatAST(fset, effectiveSpec)
							if err != nil {
								return nil, err
							}
						}
						refs := collectRefs(effectiveSpec)
						kind := "var"
						if d.Tok == token.CONST {
							kind = "const"
						}
						for _, name := range s.Names {
							if name.Name == "_" {
								continue
							}
							rec := declRecord{
								file:       file,
								pkgName:    pkgName,
								kind:       kind,
								symbol:     name.Name,
								source:     formatted,
								isTestFile: isTestFile,
								refs:       refs,
							}
							if isTestFile {
								snap.testDecls = append(snap.testDecls, rec)
							} else {
								snap.implDecls = append(snap.implDecls, rec)
							}
							snap.decls[sideTag+"|"+pkgName+"|"+kind+"|"+name.Name] = rec
						}
					}
				}
			}
		}
	}
	return snap, nil
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func reasonPriority(reason string) int {
	switch reason {
	case reasonTestMain:
		return 0
	case reasonInit:
		return 1
	case reasonHelper:
		return 2
	case reasonImpl:
		return 3
	case reasonCompanion:
		return 4
	default:
		return 5
	}
}

var platformSuffixes = []string{
	"_linux", "_darwin", "_windows", "_freebsd", "_openbsd", "_netbsd", "_unix",
	"_amd64", "_arm64", "_386", "_arm", "_ppc64le", "_s390x", "_riscv64",
}

func stripPlatformSuffixes(stem string) string {
	for {
		trimmed := false
		for _, suffix := range platformSuffixes {
			if strings.HasSuffix(stem, suffix) && len(stem) > len(suffix) {
				stem = strings.TrimSuffix(stem, suffix)
				trimmed = true
				break
			}
		}
		if !trimmed {
			return stem
		}
	}
}

func isCompanionTestFile(implFile, testFile string) bool {
	stem := strings.TrimSuffix(path.Base(implFile), ".go")
	baseStem := stripPlatformSuffixes(stem)
	tb := path.Base(testFile)
	if !strings.HasSuffix(tb, "_test.go") {
		return false
	}
	for _, candidate := range []string{stem, baseStem} {
		if candidate == "" {
			continue
		}
		if tb == candidate+"_test.go" || strings.HasPrefix(tb, candidate+"_") {
			return true
		}
	}
	return false
}

type symbolSeed struct {
	pkgName    string
	symbol     string
	reason     string
	originFile string
	hops       int
}

func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func symbolMatchesPackage(seed symbolSeed, targetPkg string) bool {
	if ast.IsExported(seed.symbol) {
		return true
	}
	return seed.pkgName == targetPkg
}

func selectWithImpacted(base, head string, includeImpacted bool, limits impactLimits) (*impactedResult, error) {
	pattern := "*_test.go"
	if includeImpacted {
		pattern = "*.go"
	}
	diff, err := git("diff", "--name-only", "--no-renames", "-z", base, head, "--", pattern)
	if err != nil {
		return nil, err
	}
	baseTree, baseNested, err := listTree(base)
	if err != nil {
		return nil, err
	}
	headTree, headNested, err := listTree(head)
	if err != nil {
		return nil, err
	}
	isNestedEither := func(file string) bool {
		return inNestedModule(file, baseNested) || inNestedModule(file, headNested)
	}
	dirs := make(map[string]bool)
	for _, file := range strings.Split(string(diff), "\x00") {
		if file == "" {
			continue
		}
		if includeImpacted {
			if !goSource(file) || isNestedEither(file) {
				continue
			}
		} else {
			if !testSource(file) {
				continue
			}
		}
		dirs[path.Dir(file)] = true
	}

	filesByDir := func(tree []string) map[string][]string {
		out := make(map[string][]string)
		for _, file := range tree {
			if includeImpacted {
				if !goSource(file) || isNestedEither(file) {
					continue
				}
			} else {
				if !testSource(file) {
					continue
				}
			}
			d := path.Dir(file)
			if dirs[d] {
				out[d] = append(out[d], file)
			}
		}
		return out
	}

	baseFilesByDir := filesByDir(baseTree)
	headFilesByDir := filesByDir(headTree)

	sortedDirs := make([]string, 0, len(dirs))
	for d := range dirs {
		sortedDirs = append(sortedDirs, d)
	}
	sort.Strings(sortedDirs)

	result := &impactedResult{
		Direct:    []test{},
		Impacted:  []impactedTest{},
		Truncated: []truncation{},
	}

	// Candidates grouped by package path ("./...").
	candidatesByPkg := make(map[string][]impactedTest)

	for _, d := range sortedDirs {
		baseSnap, err := snapshotDir(base, baseFilesByDir[d])
		if err != nil {
			return nil, err
		}
		headSnap, err := snapshotDir(head, headFilesByDir[d])
		if err != nil {
			return nil, err
		}

		declared := make(map[string]bool, len(baseSnap.tests))
		for _, item := range baseSnap.tests {
			declared[item.ident] = true
		}

		directNames := make(map[string]bool)
		for key, item := range headSnap.tests {
			old, exists := baseSnap.tests[key]
			if !exists || old.Source != item.Source {
				item.New = !declared[item.ident]
				result.Direct = append(result.Direct, item)
				directNames[item.Name] = true
			}
		}

		if !includeImpacted || len(headSnap.allTests) == 0 {
			continue
		}

		pkgPath := "./" + d
		selected := make(map[string]impactedTest)
		betterCandidate := func(a, b impactedTest) bool {
			if a.sameFile != b.sameFile {
				return a.sameFile
			}
			if a.hops != b.hops {
				return a.hops < b.hops
			}
			if a.priority != b.priority {
				return a.priority < b.priority
			}
			if a.File != b.File {
				return a.File < b.File
			}
			return a.Name < b.Name
		}
		addImpacted := func(t test, reason string, hops int, sameFile bool) {
			if directNames[t.Name] {
				return
			}
			cand := impactedTest{
				File:     t.File,
				Package:  t.Package,
				Name:     t.Name,
				New:      false,
				Reason:   reason,
				priority: reasonPriority(reason),
				hops:     hops,
				sameFile: sameFile,
			}
			if prev, exists := selected[t.Name]; exists {
				if betterCandidate(cand, prev) {
					selected[t.Name] = cand
				}
				return
			}
			selected[t.Name] = cand
		}

		// 1. TestMain changes select all tests in this directory.
		testMainChanged := false
		for pkg, src := range headSnap.testMain {
			if baseSrc, ok := baseSnap.testMain[pkg]; !ok || baseSrc != src {
				testMainChanged = true
				break
			}
		}
		if !testMainChanged {
			for pkg := range baseSnap.testMain {
				if _, ok := headSnap.testMain[pkg]; !ok {
					testMainChanged = true
					break
				}
			}
		}
		if testMainChanged {
			for _, t := range headSnap.allTests {
				addImpacted(t, reasonTestMain, 0, false)
			}
		}

		// 2. init() changes (in either impl or test files) select all tests in this directory.
		initChanged := false
		for key, srcs := range headSnap.initSrcs {
			if !slicesEqual(baseSnap.initSrcs[key], srcs) {
				initChanged = true
				break
			}
		}
		if !initChanged {
			for key := range baseSnap.initSrcs {
				if _, ok := headSnap.initSrcs[key]; !ok {
					initChanged = true
					break
				}
			}
		}
		if initChanged {
			for _, t := range headSnap.allTests {
				addImpacted(t, reasonInit, 0, false)
			}
		}

		// 3. Diff non-Test* declarations (both test helpers and implementation symbols).
		seeds := make([]symbolSeed, 0)
		// Track non-test files with changed func/method decls for companion fallback.
		implFuncFiles := make(map[string][]symbolSeed)
		recordChangedDecl := func(rec declRecord) {
			reason := reasonImpl
			if rec.isTestFile {
				reason = reasonHelper
			}
			seed := symbolSeed{
				pkgName:    rec.pkgName,
				symbol:     rec.symbol,
				reason:     reason,
				originFile: rec.file,
				hops:       0,
			}
			seeds = append(seeds, seed)
			if !rec.isTestFile && rec.isFuncOrMethod {
				implFuncFiles[rec.file] = append(implFuncFiles[rec.file], seed)
			}
		}

		for _, key := range sortedMapKeys(headSnap.decls) {
			headRec := headSnap.decls[key]
			if baseRec, ok := baseSnap.decls[key]; !ok || baseRec.source != headRec.source {
				recordChangedDecl(headRec)
			}
		}
		for _, key := range sortedMapKeys(baseSnap.decls) {
			baseRec := baseSnap.decls[key]
			if _, ok := headSnap.decls[key]; !ok {
				recordChangedDecl(baseRec)
			}
		}

		type testMatch struct {
			reason   string
			hops     int
			sameFile bool
		}
		seedCompanion := func(seed symbolSeed, testFile string) bool {
			if seed.originFile == "" {
				return false
			}
			if strings.HasSuffix(seed.originFile, "_test.go") {
				return seed.originFile == testFile
			}
			return isCompanionTestFile(seed.originFile, testFile)
		}

		// Bounded transitive propagation: max 1 hop through impl wrappers and max
		// 2 hops through test helpers so common package symbols cannot flood every
		// unrelated test in a large package at equal priority. Keying by
		// (pkg, symbol, originFile) preserves companion affinity even when a
		// shorter path from another edited file reaches the same symbol.
		const (
			maxImplHops = 1
			maxTestHops = 2
		)
		propagate := func(initial []symbolSeed) map[string]testMatch {
			active := make(map[string]symbolSeed)
			addSeed := func(s symbolSeed) bool {
				k := s.pkgName + "|" + s.symbol + "|" + s.originFile
				if prev, ok := active[k]; ok {
					if s.hops < prev.hops || (s.hops == prev.hops && reasonPriority(s.reason) < reasonPriority(prev.reason)) {
						active[k] = s
						return true
					}
					return false
				}
				active[k] = s
				return true
			}
			for _, s := range initial {
				addSeed(s)
			}
			changed := true
			for changed {
				changed = false
				activeKeys := sortedMapKeys(active)
				current := make([]symbolSeed, 0, len(activeKeys))
				for _, k := range activeKeys {
					current = append(current, active[k])
				}
				for _, id := range headSnap.implDecls {
					for _, seed := range current {
						if seed.hops >= maxImplHops {
							continue
						}
						// Impl-to-impl propagation stays within the same implementation package.
						if id.pkgName == seed.pkgName && id.refs[seed.symbol] {
							if addSeed(symbolSeed{pkgName: id.pkgName, symbol: id.symbol, reason: seed.reason, originFile: seed.originFile, hops: seed.hops + 1}) {
								changed = true
							}
						}
					}
				}
				for _, td := range headSnap.testDecls {
					for _, seed := range current {
						if seed.hops >= maxTestHops {
							continue
						}
						if td.refs[seed.symbol] && symbolMatchesPackage(seed, td.pkgName) {
							if addSeed(symbolSeed{pkgName: td.pkgName, symbol: td.symbol, reason: seed.reason, originFile: seed.originFile, hops: seed.hops + 1}) {
								changed = true
							}
						}
					}
				}
			}
			matchedTests := make(map[string]testMatch)
			activeKeys := sortedMapKeys(active)
			for _, t := range headSnap.allTests {
				for _, k := range activeKeys {
					seed := active[k]
					if t.refs[seed.symbol] && symbolMatchesPackage(seed, t.pkgName) {
						m := testMatch{
							reason:   seed.reason,
							hops:     seed.hops,
							sameFile: seedCompanion(seed, t.File),
						}
						prev, ok := matchedTests[t.Name]
						if !ok ||
							(m.sameFile && !prev.sameFile) ||
							(m.sameFile == prev.sameFile && m.hops < prev.hops) ||
							(m.sameFile == prev.sameFile && m.hops == prev.hops && reasonPriority(m.reason) < reasonPriority(prev.reason)) {
							matchedTests[t.Name] = m
						}
					}
				}
			}
			return matchedTests
		}

		if len(seeds) > 0 {
			matched := propagate(seeds)
			for _, t := range headSnap.allTests {
				if m, ok := matched[t.Name]; ok {
					addImpacted(t, m.reason, m.hops, m.sameFile)
				}
			}
		}

		// 4. Companion-file fallback for impl files with any changed func/method
		// decl that individually matched zero tests (e.g., unexported internal
		// helpers or embedded/interface methods edited alongside another func).
		if len(implFuncFiles) > 0 {
			for _, f := range sortedMapKeys(implFuncFiles) {
				unmatched := false
				for _, seed := range implFuncFiles[f] {
					if len(propagate([]symbolSeed{seed})) == 0 {
						unmatched = true
						break
					}
				}
				if !unmatched {
					continue
				}
				for _, t := range headSnap.allTests {
					if isCompanionTestFile(f, t.File) {
						addImpacted(t, reasonCompanion, 0, true)
					}
				}
			}
		}

		if len(selected) > 0 {
			cands := make([]impactedTest, 0, len(selected))
			for _, cand := range selected {
				cands = append(cands, cand)
			}
			sort.Slice(cands, func(i, j int) bool {
				return betterCandidate(cands[i], cands[j])
			})
			candidatesByPkg[pkgPath] = cands
		}
	}

	sort.Slice(result.Direct, func(i, j int) bool {
		if result.Direct[i].File == result.Direct[j].File {
			return result.Direct[i].Name < result.Direct[j].Name
		}
		return result.Direct[i].File < result.Direct[j].File
	})

	if !includeImpacted {
		return result, nil
	}

	// Enforce deterministic caps with round-robin total-cap allocation across
	// admitted packages so alphabetically early packages cannot starve later ones.
	pkgNames := make([]string, 0, len(candidatesByPkg))
	for pkg := range candidatesByPkg {
		pkgNames = append(pkgNames, pkg)
	}
	sort.Strings(pkgNames)

	admitted := pkgNames
	droppedForPkgCap := []string(nil)
	if len(admitted) > limits.maxPackages {
		droppedForPkgCap = admitted[limits.maxPackages:]
		admitted = admitted[:limits.maxPackages]
	}

	perPkgSelected := make(map[string]int, len(admitted))
	totalSelected := 0
	for totalSelected < limits.maxTotal {
		progressed := false
		for _, pkg := range admitted {
			if totalSelected >= limits.maxTotal {
				break
			}
			count := perPkgSelected[pkg]
			if count < len(candidatesByPkg[pkg]) && count < limits.maxPerPackage {
				perPkgSelected[pkg] = count + 1
				totalSelected++
				progressed = true
			}
		}
		if !progressed {
			break
		}
	}

	for _, pkg := range admitted {
		cands := candidatesByPkg[pkg]
		keep := perPkgSelected[pkg]
		if keep > 0 {
			result.Impacted = append(result.Impacted, cands[:keep]...)
		}
		if keep < len(cands) {
			truncReason := "per_package_cap"
			if keep < limits.maxPerPackage {
				truncReason = "total_cap"
			}
			result.Truncated = append(result.Truncated, truncation{
				Package:         pkg,
				Reason:          truncReason,
				TotalCandidates: len(cands),
				Selected:        keep,
			})
		}
	}
	for _, pkg := range droppedForPkgCap {
		cands := candidatesByPkg[pkg]
		result.Truncated = append(result.Truncated, truncation{
			Package:         pkg,
			Reason:          "package_cap",
			TotalCandidates: len(cands),
			Selected:        0,
		})
	}

	return result, nil
}

func main() {
	base := flag.String("base", "", "base Git revision (normally the merge base)")
	head := flag.String("head", "HEAD", "head Git revision")
	tags := flag.String("tags", "", "comma-separated build tags of the measured variant")
	noRace := flag.Bool("no-race", false, "select tests without the race build tag")
	includeImpacted := flag.Bool("include-impacted", false, "also select bounded intra-package impacted tests")
	maxPerPackage := flag.Int("max-impacted-per-package", 20, "maximum impacted tests per package")
	maxPackages := flag.Int("max-impacted-packages", 10, "maximum impacted packages")
	maxTotal := flag.Int("max-impacted-total", 80, "maximum total impacted tests")
	flag.Parse()
	if !*noRace {
		buildCtx.BuildTags = []string{"race"}
	}
	for _, tag := range strings.Split(*tags, ",") {
		if tag != "" {
			buildCtx.BuildTags = append(buildCtx.BuildTags, tag)
		}
	}
	if *base == "" {
		fmt.Fprintln(os.Stderr, "--base is required")
		os.Exit(2)
	}
	if *includeImpacted && (*maxPerPackage < 1 || *maxPackages < 1 || *maxTotal < 1) {
		fmt.Fprintln(os.Stderr, "--max-impacted-* limits must be >= 1")
		os.Exit(2)
	}
	limits := impactLimits{
		maxPerPackage: *maxPerPackage,
		maxPackages:   *maxPackages,
		maxTotal:      *maxTotal,
	}
	res, err := selectWithImpacted(*base, *head, *includeImpacted, limits)
	if err == nil {
		if *includeImpacted {
			err = json.NewEncoder(os.Stdout).Encode(res)
		} else {
			err = json.NewEncoder(os.Stdout).Encode(res.Direct)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
