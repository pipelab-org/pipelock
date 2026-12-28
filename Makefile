BINARY := pipelock
MODULE := github.com/luckyPipewrench/pipelock
VERSION    ?= $(shell ./scripts/git-version.sh 2>/dev/null || echo "0.0.0-dev.unknown")
BUILD_DATE := $(shell date -u '+%Y-%m-%dT%H:%M:%SZ')
GIT_COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
GO_VERSION := $(shell go version | awk '{print $$3}')
LICENSE_PUBLIC_KEY ?=
RULES_KEYRING_HEX ?=
RELEASE_KEYRING_HEX ?=
LDFLAGS := -ldflags "-s -w \
	-X $(MODULE)/internal/cliutil.Version=$(VERSION) \
	-X $(MODULE)/internal/cliutil.BuildDate=$(BUILD_DATE) \
	-X $(MODULE)/internal/cliutil.GitCommit=$(GIT_COMMIT) \
	-X $(MODULE)/internal/cliutil.GoVersion=$(GO_VERSION) \
	-X $(MODULE)/internal/proxy.Version=$(VERSION) \
	-X $(MODULE)/internal/license.PublicKeyHex=$(LICENSE_PUBLIC_KEY) \
	-X $(MODULE)/internal/rules.KeyringHex=$(RULES_KEYRING_HEX) \
	-X $(MODULE)/internal/release.PublicKeyringHex=$(RELEASE_KEYRING_HEX)"

.PHONY: all build build-verifier verify-examples test test-wasm-verifier bench bench-smoke bench-baseline bench-regression bench-egress bench-egress-long bench-egress-release lint preflight test-stability-check clean docker install fmt vet tidy-check fuzz stats docs-check brand-assets brand-check source-header-check reproducible-build-check \
	test-runtime-critical test-replay-harness test-sharded test-sharded-enterprise release-audit runtime-policy-audit debt-check release-check hermes-e2e test-liveproof

all: build

build:
	go build -trimpath $(LDFLAGS) -o $(BINARY) ./cmd/pipelock

verify-examples: build
	python3 -m unittest scripts.test_e2e_hermetic scripts.test_example_verification_workflow
	PIPELOCK_BIN="$(CURDIR)/$(BINARY)" ./scripts/verify-examples.sh

VERIFIER_BINARY := pipelock-verifier
LDFLAGS_VERIFIER := -ldflags "-s -w \
	-X $(MODULE)/internal/cliutil.Version=$(VERSION) \
	-X $(MODULE)/internal/cliutil.BuildDate=$(BUILD_DATE) \
	-X $(MODULE)/internal/cliutil.GitCommit=$(GIT_COMMIT) \
	-X $(MODULE)/internal/cliutil.GoVersion=$(GO_VERSION)"

build-verifier:
	go build -trimpath $(LDFLAGS_VERIFIER) -o $(VERIFIER_BINARY) ./cmd/pipelock-verifier

install:
	go install $(LDFLAGS) ./cmd/pipelock

test:
	$(MAKE) --no-print-directory test-sharded

test-wasm-verifier:
	node --test deploy/wasm-verify/chain-parity.test.js

test-runtime-critical:
	scripts/run-race-test.sh --packages "./internal/config ./internal/cli ./internal/mcp ./internal/proxy"

# Test shards mirror CI (scripts/ci_test_packages.py): the five heavy package
# scopes (proxy, scanner, MCP root, MCP subpackages, and cli/runtime, split by measured test time
# into sub-shards) plus eight balanced rest shards. Their union is the same test set as
# `make test`. The proxy sub-shards run their two packages sequentially to match
# CI's peak-memory cap. Use these to reproduce one CI shard locally, or
# to run the full suite in scoped chunks instead of the single monolithic
# `go test ./...` invocation that becomes a long pole if reused in one CI step.
# `make test` stays the canonical full local run.
TEST_SHARDS := proxy-0 proxy-1 proxy-2 proxy-3 proxy-4 proxy-5 proxy-6 proxy-7 proxy-8 scanner-0 scanner-1 scanner-2 scanner-3 scanner-4 scanner-5 mcp-0 mcp-1 mcp-2 mcp-3 mcp-4 mcp-5 mcpsub-0 mcpsub-1 runtime-0 runtime-1 rest-0 rest-1 rest-2 rest-3 rest-4 rest-5 rest-6
.PHONY: FORCE
FORCE:

# Run one CI-equivalent OSS shard, e.g. `make test-shard-proxy-0`.
test-shard-%: FORCE
	scripts/run-race-test.sh --shard $*

# Run one CI-equivalent enterprise shard, e.g. `make test-shard-enterprise-mcp-0`.
test-shard-enterprise-%: FORCE
	scripts/run-race-test.sh --tags enterprise --shard $*

# Run every OSS shard sequentially: same coverage as `make test`, sharded and
# labelled (serial to respect the local single-race-at-a-time constraint).
test-sharded:
	@for shard in $(TEST_SHARDS); do \
		echo "=== OSS test shard: $$shard ==="; \
		scripts/run-race-test.sh --shard $$shard || exit $$?; \
	done

# Run every enterprise shard sequentially (mirrors both CI enterprise matrices).
test-sharded-enterprise:
	@for shard in $(TEST_SHARDS); do \
		echo "=== enterprise test shard: $$shard ==="; \
		scripts/run-race-test.sh --tags enterprise --shard $$shard || exit $$?; \
	done

# test-replay-harness exercises the synthetic replay regression suite:
# deterministic compile + per-session replay + golden snapshot comparison.
# Refresh goldens after intentional logic changes:
#   go test ./internal/capture -run TestReplayHarness -update
test-replay-harness:
	scripts/run-race-test.sh --packages ./internal/capture --run TestReplayHarness

test-cover:
	go test -count=1 -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report: coverage.html"

# hermes-e2e runs the live-Hermes integration proof: it installs a pinned
# hermes-agent into a throwaway venv, does a real `pipelock hermes install
# --mode full`, and drives Hermes' own plugin machinery to confirm the plugin
# loads, enables, and blocks an adversarial tool call. Requires python3 +
# network (pip). Behind the hermes_e2e build tag so it never runs in `make test`.
hermes-e2e:
	# -timeout must clear the test's own scaled deadline. Its context is
	# testwait.Deadline(6m), which is 24m when CI is set, and go test
	# defaults to 10m: without this the binary panics on the outer timeout
	# before the test can report which step hung.
	go test -tags hermes_e2e -timeout 35m -run TestHermesLiveE2E -count=1 -v ./internal/cli/hermes/...

# test-liveproof runs the shipped-binary live-proof harness. It is build-tagged
# because it builds a real pipelock binary, writes real configs, binds real
# ephemeral ports, and is slower/portful enough to keep out of default CI.
test-liveproof:
	# Same reason as hermes-e2e: the longest scaled deadline here is
	# testwait.Deadline(2m), which is 8m under CI against a 10m default,
	# leaving no room for the rest of the run.
	go test -tags liveproof -timeout 20m -run TestLiveProof -count=1 -v ./internal/liveproof/...

bench:
	go test -bench=. -benchmem -count=3 -run=^$$ ./internal/scanner/ ./internal/mcp/

bench-smoke:
	python3 scripts/bench_run.py --smoke

bench-baseline:
	bash scripts/check-bench-regression.sh --update-baseline

bench-regression:
	bash scripts/check-bench-regression.sh

bench-egress:
	bash bench/egress/run-all.sh

bench-egress-long:
	bash bench/egress/run-all.sh --long

bench-egress-release:
	bash bench/egress/run-all.sh --release

.PHONY: check-lint-version
check-lint-version:
	@python3 scripts/check_lint_version.py .github/workflows/ci.yaml .github/workflows/hardening-report.yaml

fmt: check-lint-version
	# Format with the gofumpt that golangci-lint bundles, not whatever gofumpt
	# happens to be on PATH. A standalone binary drifts from the pinned one and
	# then disagrees with CI in both directions: a newer local gofumpt reports
	# files CI accepts, and an older one accepts files CI rejects.
	golangci-lint fmt ./...

vet:
	go vet ./...

preflight:
	python3 scripts/ci_preflight.py

.PHONY: install-hooks
install-hooks:
	sh scripts/install-git-hooks.sh

lint: check-lint-version vet
	golangci-lint run ./...
	./scripts/check-test-stability.sh
	./scripts/check-test-deadline-scaling.sh

test-stability-check:
	./scripts/check-test-stability.sh

release-audit:
	./scripts/release-audit.sh

runtime-policy-audit:
	./scripts/runtime-policy-audit.sh

debt-check: check-lint-version
	golangci-lint run --enable-only dupl,gocyclo,gocognit,maintidx ./...

release-check: test lint release-audit runtime-policy-audit

tidy-check:
	@go mod tidy -diff

clean:
	rm -f $(BINARY) $(VERIFIER_BINARY) coverage.out coverage.html

docker:
	docker build \
		--build-arg VERSION=$(VERSION) \
		--build-arg BUILD_DATE=$(BUILD_DATE) \
		--build-arg GIT_COMMIT=$(GIT_COMMIT) \
		--build-arg LICENSE_PUBLIC_KEY=$(LICENSE_PUBLIC_KEY) \
		--build-arg RULES_KEYRING_HEX=$(RULES_KEYRING_HEX) \
		--build-arg RELEASE_KEYRING_HEX=$(RELEASE_KEYRING_HEX) \
		-t $(BINARY):$(VERSION) -t $(BINARY):latest .

fuzz:
	@python3 scripts/fuzz-targets.py

stats: ## Print canonical stats
	@bash -c 'out="$$(go test -race -count=1 -run "^TestCanonicalStats$$" -v ./internal/config/ 2>&1)"; status=$$?; if [ "$$status" -ne 0 ]; then printf "%s\n" "$$out" >&2; exit "$$status"; fi; for pattern in "^--- PASS: TestCanonicalStats([[:space:]]|$$)" "^[[:space:]]+stats_test\.go:[0-9]+:[[:space:]]+DLP patterns:[[:space:]]+[0-9]+[[:space:]]*$$" "^[[:space:]]+stats_test\.go:[0-9]+:[[:space:]]+Response patterns:[[:space:]]+[0-9]+[[:space:]]*$$" "^[[:space:]]+stats_test\.go:[0-9]+:[[:space:]]+Chain patterns:[[:space:]]+[0-9]+[[:space:]]*$$" "^[[:space:]]+stats_test\.go:[0-9]+:[[:space:]]+Preset files:[[:space:]]+[0-9]+[[:space:]]*$$" "^[[:space:]]+stats_test\.go:[0-9]+:[[:space:]]+Direct deps:[[:space:]]+[0-9]+[[:space:]]*$$"; do if ! printf "%s\n" "$$out" | grep -Eq -- "$$pattern"; then printf "%s\n" "$$out" >&2; echo "stats: TestCanonicalStats did not produce expected output (missing pattern: $$pattern)" >&2; exit 1; fi; done; printf "%s\n" "$$out" | grep -E "^[[:space:]]+stats_test\.go:[0-9]+:[[:space:]]+(DLP patterns|Response patterns|Chain patterns|Preset files|Direct deps):|^--- (PASS|FAIL): TestCanonicalStats|^(PASS|FAIL)$$"'

docs-check: ## Check public docs, release surfaces and local links
	@./scripts/docs-check.sh

brand-assets: ## Regenerate canonical SVG brand assets
	@python3 scripts/render_brand.py

brand-check: ## Verify SVG masters and raster provenance
	@python3 scripts/render_brand.py --check

source-header-check: ## Verify source files carry the required copyright and license notices
	@./scripts/check-source-headers.sh

reproducible-build-check: ## Build the OSS binary twice and require identical bytes
	@./scripts/check-reproducible-build.sh
