// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

import { createHash } from "node:crypto";
import {
  closeSync,
  fstatSync,
  mkdtempSync,
  openSync,
  readSync,
  rmSync,
  statSync,
  writeSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { canonicalJSONString } from "../canonical.js";
import { trimGoSpace } from "../line-space.js";
import type { JSONValue } from "../types.js";
import { decodeUTF8, rejectFoldedKeys } from "../util.js";
import { openEvidence } from "./input.js";
import type { V3Result } from "./result.js";
import { verifyV3PathsWithInspection, type Verification } from "./verify.js";
import { digest } from "./wire.js";

const limit = 16384;
const algorithm = "ml-dsa-87";
const kind = "receipt-head-witness";
const context = Buffer.from("pipelock/receipt-head-witness/v2");
const v1Domain = "pipelock/receipt-v3/witness/v1\0";
const prefixVerdict = "VALID PREFIX, END UNPROVEN";

export interface V3WitnessReport {
  receipt: string;
  witness: "verified" | "failed" | "unsupported" | "not_checked";
  exit_code: 0 | 1 | 2 | 3;
  error?: string;
}

interface Head {
  format: "v3";
  chain: string;
  sequence: bigint;
  record: string;
  signer: string;
  state: "prefix" | "closed" | "unsealed";
}

type Packet = { signature: Buffer } | { head: Head; keyID: string; signature: Buffer };

class UnsupportedWitness extends Error {}

function readSmall(path: string): Buffer {
  const fd = openEvidence(path);
  try {
    const data = Buffer.alloc(limit + 1);
    let offset = 0;
    while (offset < data.length) {
      const read = readSync(fd, data, offset, data.length - offset, null);
      if (!read) break;
      offset += read;
    }
    return data.subarray(0, offset);
  } finally {
    closeSync(fd);
  }
}

function isHex(value: unknown, size: number): value is string {
  return typeof value === "string" && value.length === size && !/[^0-9a-f]/u.test(value);
}

function isDigest(value: unknown): value is string {
  return typeof value === "string" && value.startsWith("sha256:") && isHex(value.slice(7), 64);
}

function readPin(path: string): { id: string; key: Buffer } {
  const bytes = readSmall(path);
  if (bytes.length > limit) throw new Error("witness pin exceeds size limit");
  const text = trimGoSpace(decodeUTF8(bytes, "witness pin"));
  if (!isHex(text, 5184)) throw new Error("expected lowercase hexadecimal ML-DSA-87 pin");
  const key = Buffer.from(text, "hex");
  return { id: algorithm + ":" + digest(key).slice(7), key };
}

function object(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function exact(value: unknown, fields: readonly string[]): value is Record<string, unknown> {
  return (
    object(value) &&
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field))
  );
}

function signature(value: unknown): Buffer {
  if (typeof value === "string") {
    const raw = Buffer.from(value, "base64");
    if (raw.length === 4627 && raw.toString("base64") === value) return raw;
  }
  throw new Error("expected a canonical base64 ML-DSA-87 signature");
}

function parsePacket(data: Buffer): Packet {
  if (data.length > limit) throw new Error("witness packet exceeds size limit");
  const text = decodeUTF8(data, "witness packet");
  // Check JSON syntax before replacing numeric tokens. Use JSON numbers as
  // indexes on the second pass so even Node 20 preserves int64/uint64 values.
  JSON.parse(text);
  const numbers: bigint[] = [];
  const indexed = text.replace(
    /"(?:[^"\\]|\\[\s\S])*"|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/gu,
    (token) => {
      if (token[0] === '"') return token;
      if (/[.eE]/u.test(token) || token === "-0")
        throw new Error("expected canonical decimal witness integers");
      return String(numbers.push(BigInt(token)) - 1);
    },
  );
  rejectFoldedKeys(indexed);
  const value: unknown = JSON.parse(indexed, (_key, item: unknown) =>
    typeof item === "number" ? numbers[item] : item,
  );
  const int64 = 1n << 63n;
  if (
    !object(value) ||
    typeof value.version !== "bigint" ||
    value.version < -int64 ||
    value.version >= int64
  )
    throw new Error("expected a witness object with integer version");
  if (!Object.hasOwn(value, "kind")) {
    if (
      !exact(value, ["version", "algorithm", "signature"]) ||
      !value.version ||
      typeof value.algorithm !== "string" ||
      !value.algorithm
    )
      throw new Error("expected witness version, algorithm and signature");
    if (value.version !== 1n || value.algorithm !== algorithm)
      throw new UnsupportedWitness("unsupported witness version or algorithm");
    return { signature: signature(value.signature) };
  }
  if (!exact(value, ["kind", "version", "head", "signature"]))
    throw new Error("unexpected witness packet members");
  if (value.kind !== kind) throw new Error("invalid witness kind");
  if (value.version !== 2n) throw new UnsupportedWitness("unsupported witness version");
  const h = value.head;
  if (!exact(h, ["format", "chain", "sequence", "record", "signer", "state"]))
    throw new Error("unexpected witness head members");
  if (typeof h.format !== "string") throw new Error("invalid witness format");
  if (h.format !== "v3") throw new UnsupportedWitness("unsupported witness format");
  const uint64 = 1n << 64n;
  if (
    typeof h.chain !== "string" ||
    !h.chain ||
    typeof h.sequence !== "bigint" ||
    h.sequence < 0n ||
    h.sequence >= uint64 ||
    !isDigest(h.record) ||
    !isDigest(h.signer) ||
    (h.state !== "prefix" && h.state !== "closed" && h.state !== "unsealed")
  )
    throw new Error("invalid witness head");
  const head: Head = {
    format: h.format,
    chain: h.chain,
    sequence: h.sequence,
    record: h.record,
    signer: h.signer,
    state: h.state,
  };
  if (typeof value.signature !== "string") throw new Error("invalid witness signature line");
  const [alg, hash, encoded, ...extra] = value.signature.split(":");
  if (alg !== algorithm || !isHex(hash, 64) || extra.length)
    throw new Error("invalid witness signature line");
  return { head, keyID: alg + ":" + hash, signature: signature(encoded) };
}

function encodeHead(head: Head): Buffer {
  return Buffer.from(
    `{"format":${canonicalJSONString(head.format)},"chain":${canonicalJSONString(head.chain)},"sequence":${head.sequence.toString()},"record":${canonicalJSONString(head.record)},"signer":${canonicalJSONString(head.signer)},"state":${canonicalJSONString(head.state)}}`,
    "utf8",
  );
}

function matches(v: Verification, head: Head): boolean {
  if (v.result.verdict !== "VALID" && v.result.verdict !== prefixVerdict) return false;
  const stream = v.result.histories
    .flatMap((history) => history.streams)
    .find((row) => row.stream === head.chain);
  if (!stream?.tip || stream.signer !== head.signer || head.sequence > BigInt(stream.tip.seq))
    return false;
  const end = head.state === "unsealed" ? "superseded_unsealed" : head.state;
  if (head.state !== "prefix" && (stream.end !== end || BigInt(stream.tip.seq) !== head.sequence))
    return false;
  const target = Number(head.sequence);
  for (const record of v.store.walk(head.chain, target)) {
    if (record.seq === target && record.id === head.record) return true;
  }
  return false;
}

function statement(result: V3Result, files: string[], signer: string): Record<string, JSONValue> {
  if (
    result.verdict !== "VALID" ||
    result.integrity !== "ok" ||
    result.completeness !== "complete" ||
    result.trust_state !== "pinned" ||
    result.trust.mode !== "pinned_keys" ||
    result.trust.keys.length !== 1 ||
    result.trust.keys[0] !== signer ||
    result.findings.length ||
    result.accepted.length ||
    result.counts.scope !== "full_history" ||
    !result.counts.complete ||
    result.histories.length !== 1 ||
    result.legacy.length ||
    result.ignored_files
  )
    throw new UnsupportedWitness("witness requires one complete pinned v3 history");
  const history = result.histories[0];
  const next = new Map(history.streams.map((row) => [row.previous ?? "", row]));
  const streams = [];
  let previous = "";
  while (next.has(previous)) {
    const row = next.get(previous)!;
    next.delete(previous);
    const tip = row.tip;
    if (
      row.end !== "closed" ||
      row.signer !== signer ||
      !tip ||
      row.last?.record !== tip.record ||
      row.last.seq !== tip.seq ||
      row.records !== tip.seq + 1
    )
      break;
    streams.push({ first: 0, head: tip.record, last: tip.seq, stream: row.stream });
    previous = row.stream;
  }
  if (!streams.length || streams.length !== history.streams.length)
    throw new UnsupportedWitness("witness requires all streams closed from sequence zero");
  return { algorithm, files, lineage: history.lineage, signer, streams };
}

function snapshot(
  paths: readonly string[],
  directory: string,
): { copies: string[]; files: string[] } {
  const files: string[] = [];
  const buffer = Buffer.alloc(64 << 10);
  const copies = paths.map((path) => {
    const name = basename(path);
    if (paths.length > 1 && !name.endsWith(".receipt-v3.jsonl"))
      throw new Error("multiple witness inputs require named v3 receipt shards");
    const target = join(directory, name);
    const source = openEvidence(path);
    try {
      const output = openSync(target, "wx", 0o600);
      try {
        let left = fstatSync(source).size;
        const hash = createHash("sha256");
        while (left > 0) {
          const read = readSync(source, buffer, 0, Math.min(left, buffer.length), null);
          if (!read) throw new Error("receipt file shrank during snapshot");
          let offset = 0;
          while (offset < read) offset += writeSync(output, buffer, offset, read - offset);
          hash.update(buffer.subarray(0, read));
          left -= read;
        }
        if (readSync(source, buffer, 0, 1, null))
          throw new Error("receipt file grew during snapshot");
        files.push("sha256:" + hash.digest("hex"));
      } finally {
        closeSync(output);
      }
    } finally {
      closeSync(source);
    }
    return target;
  });
  return { copies, files };
}

/** Verify a detached v1 or v2 v3 file-set witness against external pins. */
export async function verifyV3Witness(
  paths: readonly string[],
  receiptKey: string,
  witnessPath: string | undefined,
  witnessKeys: readonly string[],
): Promise<V3WitnessReport> {
  const inputs = [...paths];
  let receipt = "not_verified";
  const failure = (code: 1 | 2 | 3, error: unknown): V3WitnessReport => ({
    receipt,
    witness: code === 1 ? "failed" : code === 3 ? "unsupported" : "not_checked",
    exit_code: code,
    error: error instanceof Error ? error.message : String(error),
  });
  try {
    if (!inputs.length || !witnessPath || !isHex(receiptKey, 64) || !witnessKeys.length)
      throw new Error("expected receipt files, receipt pin, witness packet, and witness pins");
    const pins = witnessKeys.map(readPin);
    const data = readSmall(witnessPath);
    let packet: Packet;
    try {
      packet = parsePacket(data);
    } catch (error) {
      return failure(error instanceof UnsupportedWitness ? 3 : 1, error);
    }
    if (inputs.some((path) => statSync(path).isDirectory()))
      return failure(3, "whole-directory witness verification is unsupported");

    const options = { keys: [receiptKey] };
    const { ml_dsa87 } = await import("@noble/post-quantum/ml-dsa.js");
    let verified: boolean;
    if ("head" in packet) {
      const { head, keyID, signature } = packet;
      let matched = false;
      const { result } = await verifyV3PathsWithInspection(inputs, options, (v) => {
        matched = matches(v, head);
      });
      receipt = result.verdict;
      if (!matched)
        return failure(
          receipt === "UNSUPPORTED" || receipt === "INCOMPLETE" ? 3 : 1,
          "receipt does not establish the witnessed position",
        );
      const message = encodeHead(head);
      verified = pins.some(
        ({ id, key }) => id === keyID && ml_dsa87.verify(signature, message, key, { context }),
      );
    } else {
      const directory = mkdtempSync(join(tmpdir(), "pipelock-witness-"));
      try {
        const { copies, files } = snapshot(inputs, directory);
        const { result } = await verifyV3PathsWithInspection(copies, {
          ...options,
          explicitV3: inputs.length === 1,
        });
        receipt = result.verdict;
        if (result.exit_code) return failure(result.exit_code, "receipt verification failed");
        const body = statement(result, files, digest(Buffer.from(receiptKey, "hex")));
        verified = pins.some(({ id, key }) =>
          ml_dsa87.verify(
            packet.signature,
            Buffer.from(v1Domain + canonicalJSONString({ ...body, witness: id })),
            key,
          ),
        );
      } finally {
        rmSync(directory, { recursive: true, force: true });
      }
    }
    return verified
      ? { receipt, witness: "verified", exit_code: 0 }
      : failure(1, "witness signature does not match any independently pinned key");
  } catch (error) {
    return failure(error instanceof UnsupportedWitness ? 3 : 2, error);
  }
}
