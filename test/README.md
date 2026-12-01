<!--
Copyright 2026 Pipelock contributors
SPDX-License-Identifier: Apache-2.0
-->

# Manual Integration and Conformance Rigs

`test/` holds standalone, manually driven validation environments that are
skipped by root `go test ./...` (`test/secureiqlab/` contains three nested Go
modules for its Docker Compose services, and `test/mcp-2026-07-28/` is a Python
conformance rig).

## Contents

- `test/mcp-2026-07-28/` — Standalone MCP 2026-07-28 protocol conformance rig.
  Drives the official Python MCP SDK client against the official SDK server
  through Pipelock's MCP reverse proxy and checks the server-side request trace.
  Requires Linux (`ss` for port readiness) and a local `.venv` with
  `mcp==2.0.0` installed (`python3 -m venv .venv && .venv/bin/pip install mcp==2.0.0`)
  before running `./verify.sh` (see the header in
  [verify.sh](mcp-2026-07-28/verify.sh)).
- `test/secureiqlab/` — Docker Compose validation harness (mock LLM, mock MCP,
  log collector, and TLS init) for adversarial agent scenarios. See
  [test/secureiqlab/README.md](secureiqlab/README.md). This directory contains
  deliberate synthetic credentials and is explicitly excluded from secret
  scanning in `.gitleaks.toml` and CI self-scan.

## Where other tests and fixtures live

- **Go unit and integration tests:** `*_test.go` files next to the packages they
  test under `cmd/`, `internal/`, `enterprise/`, and `sdk/` (with package-local
  fixtures under `*/testdata/`).
- **Cross-implementation contract fixture:**
  [testdata/python_verifier_fixture/](../testdata/python_verifier_fixture/README.md),
  invoked by `internal/contract/python_roundtrip_test.go`.
- **Standalone WebSocket helper:** `tests/ws-helper/` (built on demand via
  `go build ./tests/ws-helper`; `tests/` is not a second Go test suite).
- **Runnable examples and installer E2E checks:**
  [examples/](../examples/README.md) and `scripts/e2e/`, run via
  `make verify-examples`.
