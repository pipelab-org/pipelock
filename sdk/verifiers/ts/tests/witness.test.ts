// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { verifyV3Witness } from "../src/index.js";

interface Request {
  receipt_key: string;
  witness_keys: string[];
}

interface Vector {
  inputs: string[];
  witness: string;
  witness_keys?: string[];
  exit_code: number;
}

for (const profile of ["witness-v1", "witness-v2"]) {
  const dir = new URL(`../../../../conformance/testdata/${profile}/`, import.meta.url);
  const path = (name: string) => fileURLToPath(new URL(name, dir));
  const request: Request = JSON.parse(readFileSync(path("request.json"), "utf8"));
  const vectors: Vector[] = JSON.parse(readFileSync(path("expect.json"), "utf8"));
  for (const vector of vectors) {
    test(`${profile}: ${vector.witness} (${vector.exit_code})`, async () => {
      const result = await verifyV3Witness(
        vector.inputs.map(path),
        request.receipt_key,
        path(vector.witness),
        (vector.witness_keys ?? request.witness_keys).map(path),
      );
      assert.equal(result.exit_code, vector.exit_code, JSON.stringify(result));
      assert.equal(result.witness === "verified", vector.exit_code === 0);
    });
  }
}

test("witness-v2: uint64 sequence above MAX_SAFE_INTEGER parses like Go/Rust/Python", async () => {
  const v2Dir = new URL("../../../../conformance/testdata/witness-v2/", import.meta.url);
  const v2Path = (name: string) => fileURLToPath(new URL(name, v2Dir));
  const unsupDir = new URL(
    "../../../../conformance/testdata/v3/g01-unsupported-version/",
    import.meta.url,
  );
  const unsupReq = JSON.parse(
    readFileSync(fileURLToPath(new URL("request.json", unsupDir)), "utf8"),
  );
  const unsupInput = fileURLToPath(new URL(unsupReq.inputs[0], unsupDir));
  const req: Request = JSON.parse(readFileSync(v2Path("request.json"), "utf8"));
  const prefixText = readFileSync(v2Path("prefix.json"), "utf8");
  const scratch = mkdtempSync(join(tmpdir(), "pipelock-ts-witness-"));
  try {
    const validUint64 = join(scratch, "valid-u64.json");
    writeFileSync(validUint64, prefixText.replace('"sequence":0', '"sequence":9007199254740992'));
    const res = await verifyV3Witness([unsupInput], req.receipt_key, validUint64, [
      v2Path("first.pub"),
    ]);
    assert.equal(res.exit_code, 3, JSON.stringify(res));
    assert.equal(res.witness, "unsupported");

    const overflowUint64 = join(scratch, "overflow-u64.json");
    writeFileSync(
      overflowUint64,
      prefixText.replace('"sequence":0', '"sequence":18446744073709551616'),
    );
    const bad = await verifyV3Witness([unsupInput], req.receipt_key, overflowUint64, [
      v2Path("first.pub"),
    ]);
    assert.equal(bad.exit_code, 1, JSON.stringify(bad));
    assert.equal(bad.witness, "failed");
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});

test("directory discovery ignores receipt-head-witness sidecars", async () => {
  const { verifyV3Paths } = await import("../src/v3/verify.js");
  const fixtureDir = new URL(
    "../../../../conformance/testdata/v3/g01-explicit-v3/",
    import.meta.url,
  );
  const req = JSON.parse(readFileSync(fileURLToPath(new URL("request.json", fixtureDir)), "utf8"));
  const scratch = mkdtempSync(join(tmpdir(), "pipelock-ts-sidecar-"));
  try {
    const hex64 = "0123456789abcdef".repeat(4);
    for (const kind of ["legacy", "v3", "group"]) {
      writeFileSync(join(scratch, `receipt-witness-${kind}-${hex64}.json`), "{}");
    }
    const { result: res } = await verifyV3Paths([scratch], {
      directory: true,
      keys: [req.keys[0]],
    });
    assert.equal(res.ignored_files, 0, JSON.stringify(res));

    for (const nearMiss of [
      `receipt-witness-other-${hex64}.json`,
      "receipt-witness-v3-short.json",
      `receipt-witness-v3-${hex64}.txt`,
    ]) {
      writeFileSync(join(scratch, nearMiss), "{}");
    }
    const { result: resAfter } = await verifyV3Paths([scratch], {
      directory: true,
      keys: [req.keys[0]],
    });
    assert.equal(resAfter.ignored_files, 3, JSON.stringify(resAfter));
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});
