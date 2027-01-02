// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use base64::{engine::general_purpose::STANDARD, Engine};
use ml_dsa::{EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{
    digest, input_error, is_digest, lower_hex, open, result::PREFIX, verify_paths_with_position,
    Options, Verifier, FILE_SUFFIX,
};
use crate::{canonical::go_json_bytes, util::Result};

const LIMIT: usize = 16384;
const ALGORITHM: &str = "ml-dsa-87";
const KIND: &str = "receipt-head-witness";
const CONTEXT: &[u8] = b"pipelock/receipt-head-witness/v2";
type Pin = (String, VerifyingKey<MlDsa87>);

/// Verification outcomes for a detached receipt witness.
#[derive(Debug, Serialize)]
pub struct WitnessReport {
    pub receipt: String,
    pub witness: &'static str,
    pub exit_code: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl WitnessReport {
    fn fail(&mut self, code: i32, reason: impl Into<String>) {
        self.exit_code = code;
        self.witness = match code {
            1 => "failed",
            3 => "unsupported",
            _ => "not_checked",
        };
        self.error = Some(reason.into());
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClosedPacket {
    version: i64,
    algorithm: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeadPacket {
    kind: String,
    version: i64,
    head: WitnessHead,
    signature: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WitnessHead {
    format: String,
    chain: String,
    sequence: u64,
    record: String,
    signer: String,
    state: String,
}

impl WitnessHead {
    pub(super) fn matches(&self, verifier: &Verifier<'_>) -> Result<bool> {
        let Some(stream) = verifier.streams.get(&self.chain) else {
            return Ok(false);
        };
        let summary = &stream.summary;
        let Some(tip) = &summary.tip else {
            return Ok(false);
        };
        let end_matches = match self.state.as_str() {
            "prefix" => true,
            "closed" => summary.end == "closed" && tip.seq == self.sequence,
            "unsealed" => summary.end == "superseded_unsealed" && tip.seq == self.sequence,
            _ => false,
        };
        if !end_matches || summary.signer != self.signer || self.sequence > tip.seq {
            return Ok(false);
        }
        Ok(verifier
            .store
            .at(&self.chain, self.sequence)?
            .is_some_and(|item| item.id == self.record))
    }
}

enum Packet {
    Closed(Signature<MlDsa87>),
    Head(WitnessHead, String, Signature<MlDsa87>),
}

fn parse_signature(encoded: &str) -> Option<Signature<MlDsa87>> {
    let raw = STANDARD.decode(encoded).ok()?;
    if STANDARD.encode(&raw) != encoded {
        return None;
    }
    Signature::try_from(raw.as_slice()).ok()
}

fn packet(data: &[u8]) -> std::result::Result<Packet, (i32, &'static str)> {
    let invalid = (1, "malformed witness packet");
    if data.len() > LIMIT {
        return Err((1, "witness packet exceeds size limit"));
    }
    let text = std::str::from_utf8(data).map_err(|_| invalid)?;
    // The typed parse below rejects duplicates, unknown members and lone case
    // aliases without imposing the narrower v3 receipt number range.
    let shape: Value = serde_json::from_str(text).map_err(|_| invalid)?;
    if !shape.is_object() {
        return Err(invalid);
    }
    if shape.get("kind").is_some() {
        if !shape.get("head").is_some_and(Value::is_object) {
            return Err(invalid);
        }
        let file: HeadPacket = serde_json::from_str(text).map_err(|_| invalid)?;
        if file.kind != KIND {
            return Err(invalid);
        }
        if file.version != 2 {
            return Err((3, "unsupported witness version"));
        }
        let head = file.head;
        if head.format != "v3" {
            return Err((3, "unsupported witness format"));
        }
        if head.chain.is_empty()
            || !is_digest(&head.record)
            || !is_digest(&head.signer)
            || !matches!(head.state.as_str(), "prefix" | "closed" | "unsealed")
        {
            return Err(invalid);
        }
        let (key, encoded) = file.signature.rsplit_once(':').ok_or(invalid)?;
        if !key
            .strip_prefix("ml-dsa-87:")
            .is_some_and(|id| lower_hex(id, 64))
        {
            return Err(invalid);
        }
        Ok(Packet::Head(
            head,
            key.into(),
            parse_signature(encoded).ok_or(invalid)?,
        ))
    } else {
        let file: ClosedPacket = serde_json::from_str(text).map_err(|_| invalid)?;
        if file.version == 0 || file.algorithm.is_empty() {
            return Err(invalid);
        }
        if file.version != 1 || file.algorithm != ALGORITHM {
            return Err((3, "unsupported witness version or algorithm"));
        }
        Ok(Packet::Closed(
            parse_signature(&file.signature).ok_or(invalid)?,
        ))
    }
}

fn read_small(path: &Path) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    open(path)?
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|err| input_error(err.to_string()))?;
    Ok(data)
}

fn pin(path: &Path) -> Result<Pin> {
    let value = read_small(path)?;
    let key = std::str::from_utf8(&value)
        .map_err(|err| input_error(err.to_string()))?
        .trim();
    if value.len() > LIMIT || !lower_hex(key, 5184) {
        return Err(input_error("expected lowercase hexadecimal ML-DSA-87 pin"));
    }
    let raw = hex::decode(key).map_err(|err| input_error(err.to_string()))?;
    let id = format!("{ALGORITHM}:{}", hex::encode(Sha256::digest(&raw)));
    let encoded = EncodedVerifyingKey::<MlDsa87>::try_from(raw.as_slice())
        .map_err(|err| input_error(err.to_string()))?;
    Ok((id, VerifyingKey::decode(&encoded)))
}

struct Snapshot(PathBuf);

impl Snapshot {
    fn create() -> Result<Self> {
        let mut random = [0; 16];
        getrandom::fill(&mut random).map_err(|err| input_error(err.to_string()))?;
        let path = std::env::temp_dir().join(format!("pipelock-witness-{}", hex::encode(random)));
        let mut builder = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path).map_err(snapshot_error)?;
        Ok(Self(path))
    }

    fn copy(&self, paths: &[PathBuf]) -> Result<(Vec<PathBuf>, Vec<String>)> {
        let mut copies = Vec::with_capacity(paths.len());
        let mut hashes = Vec::with_capacity(paths.len());
        let mut buffer = vec![0; 64 << 10];
        for path in paths {
            let name = path
                .file_name()
                .ok_or_else(|| input_error("expected receipt filename"))?;
            if paths.len() > 1 && !name.to_string_lossy().ends_with(FILE_SUFFIX) {
                return Err(input_error(
                    "multiple witness inputs require named v3 shards",
                ));
            }
            let target = self.0.join(name);
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut source = open(path)?;
            let mut out = options.open(&target).map_err(snapshot_error)?;
            let mut left = source.metadata().map_err(snapshot_error)?.len();
            let mut hash = Sha256::new();
            while left != 0 {
                let size = left.min(buffer.len() as u64) as usize;
                let block = &mut buffer[..size];
                source.read_exact(block).map_err(snapshot_error)?;
                out.write_all(block).map_err(snapshot_error)?;
                hash.update(block);
                left -= size as u64;
            }
            if source.read(&mut buffer[..1]).map_err(snapshot_error)? != 0 {
                return Err(input_error("receipt grew during snapshot"));
            }
            copies.push(target);
            hashes.push(format!("sha256:{}", hex::encode(hash.finalize())));
        }
        Ok((copies, hashes))
    }
}

fn snapshot_error(err: io::Error) -> crate::util::VerifierError {
    input_error(format!("snapshot receipt file: {err}"))
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn closed_message(result: &Value, files: &[String], signer: &str) -> Option<Value> {
    let histories = result["histories"].as_array()?;
    if result["verdict"] != "VALID"
        || result["integrity"] != "ok"
        || result["completeness"] != "complete"
        || result["trust_state"] != "pinned"
        || result["trust"] != json!({"mode": "pinned_keys", "keys": [signer]})
        || result["findings"] != json!([])
        || result["accepted"] != json!([])
        || result["counts"]["scope"] != "full_history"
        || result["counts"]["complete"] != true
        || result["legacy"] != json!([])
        || result["ignored_files"] != 0
        || histories.len() != 1
    {
        return None;
    }
    let history = &histories[0];
    let rows = history["streams"].as_array()?;
    let mut next: BTreeMap<_, _> = rows
        .iter()
        .map(|row| (row["previous"].as_str().unwrap_or(""), row))
        .collect();
    let mut previous = "";
    let mut streams = Vec::new();
    while let Some(row) = next.remove(previous) {
        let tip = &row["tip"];
        let last = tip["seq"].as_u64()?;
        if row["end"] != "closed"
            || row["signer"] != signer
            || row["last"] != *tip
            || row["records"] != last + 1
        {
            return None;
        }
        previous = row["stream"].as_str()?;
        streams.push(json!({"first": 0, "head": tip["record"], "last": last, "stream": previous}));
    }
    if streams.is_empty() || streams.len() != rows.len() {
        return None;
    }
    Some(json!({
        "algorithm": ALGORITHM, "files": files, "lineage": history["lineage"],
        "signer": signer, "streams": streams,
    }))
}

/// Verify the closed v1 or automatic v2 v3 file-set profile against external pins.
pub fn verify_witness(
    paths: &[PathBuf],
    receipt_key: &str,
    witness: Option<&Path>,
    witness_keys: &[PathBuf],
) -> WitnessReport {
    let mut report = WitnessReport {
        receipt: "not_verified".into(),
        witness: "not_checked",
        exit_code: 0,
        error: None,
    };
    if let Err(err) = check(paths, receipt_key, witness, witness_keys, &mut report) {
        report.fail(2, err.to_string());
    }
    report
}

fn check(
    paths: &[PathBuf],
    receipt_key: &str,
    witness: Option<&Path>,
    witness_keys: &[PathBuf],
    report: &mut WitnessReport,
) -> Result<()> {
    let witness = witness
        .filter(|_| !paths.is_empty() && lower_hex(receipt_key, 64) && !witness_keys.is_empty())
        .ok_or_else(|| {
            input_error("expected receipt files, receipt pin, witness packet, and witness pins")
        })?;
    let pins: Vec<_> = witness_keys
        .iter()
        .map(|path| pin(path))
        .collect::<Result<_>>()?;
    let packet = match packet(&read_small(witness)?) {
        Ok(packet) => packet,
        Err((code, reason)) => {
            report.fail(code, reason);
            return Ok(());
        }
    };
    if paths.iter().any(|path| path.is_dir()) {
        report.fail(3, "whole-directory witness verification is unsupported");
        return Ok(());
    }
    let mut options = Options {
        keys: vec![receipt_key.into()],
        ..Default::default()
    };
    let verified = match packet {
        Packet::Closed(signature) => {
            options.explicit_v3 = paths.len() == 1;
            let snapshot = Snapshot::create()?;
            let (copies, files) = snapshot.copy(paths)?;
            let result = super::verify_paths(&copies, &options)?;
            let view: Value =
                serde_json::from_slice(result.json()).map_err(|e| input_error(e.to_string()))?;
            report.receipt = view["verdict"].as_str().unwrap_or("").into();
            if result.exit_code() != 0 {
                report.fail(result.exit_code(), "receipt verification failed");
                return Ok(());
            }
            let signer = digest(&hex::decode(receipt_key).map_err(|e| input_error(e.to_string()))?);
            let Some(mut statement) = closed_message(&view, &files, &signer) else {
                report.fail(3, "witness requires one complete pinned v3 history");
                return Ok(());
            };
            let mut verified = false;
            for (id, pin) in &pins {
                statement["witness"] = json!(id);
                let mut message = b"pipelock/receipt-v3/witness/v1\0".to_vec();
                message.extend(go_json_bytes(&statement).map_err(|e| input_error(e.to_string()))?);
                if pin.verify_with_context(&message, b"", &signature) {
                    verified = true;
                    break;
                }
            }
            verified
        }
        Packet::Head(head, key_id, signature) => {
            let (result, matched) = verify_paths_with_position(paths, &options, Some(&head))?;
            let view: Value =
                serde_json::from_slice(result.json()).map_err(|e| input_error(e.to_string()))?;
            report.receipt = view["verdict"].as_str().unwrap_or("").into();
            if !matched || !matches!(report.receipt.as_str(), "VALID" | PREFIX) {
                let code = if matches!(report.receipt.as_str(), "UNSUPPORTED" | "INCOMPLETE") {
                    3
                } else {
                    1
                };
                report.fail(code, "receipt does not establish the witnessed position");
                return Ok(());
            }
            let message = go_json_bytes(&head).map_err(|e| input_error(e.to_string()))?;
            pins.iter().any(|(id, key)| {
                id == &key_id && key.verify_with_context(&message, CONTEXT, &signature)
            })
        }
    };
    if verified {
        report.witness = "verified";
    } else {
        report.fail(
            1,
            "witness signature does not match any independently pinned key",
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_rejects_json_array_encodings() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../conformance/testdata/witness-v1/witness.json"
        ))
        .expect("parse witness-v1 fixture");
        let valid_sig = fixture["signature"]
            .as_str()
            .expect("fixture signature string");
        assert!(
            parse_signature(valid_sig).is_some(),
            "fixture ML-DSA-87 signature must parse cleanly"
        );

        let closed_array = format!(r#"[1,"ml-dsa-87","{valid_sig}"]"#);
        assert_eq!(
            packet(closed_array.as_bytes()).err(),
            Some((1, "malformed witness packet"))
        );

        let head_array = format!(
            r#"{{"kind":"receipt-head-witness","version":2,"head":["v3","abc",0,"sha256:0000000000000000000000000000000000000000000000000000000000000000","sha256:0000000000000000000000000000000000000000000000000000000000000000","closed"],"signature":"ml-dsa-87:0000000000000000000000000000000000000000000000000000000000000000:{valid_sig}"}}"#
        );
        assert_eq!(
            packet(head_array.as_bytes()).err(),
            Some((1, "malformed witness packet"))
        );
    }
}
