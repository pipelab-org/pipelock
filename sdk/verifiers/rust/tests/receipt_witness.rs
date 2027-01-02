// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

use std::{fs, path::Path};

use pipelock_verifier_rs::v3::verify_witness;
use serde::Deserialize;

#[derive(Deserialize)]
struct Request {
    receipt_key: String,
    witness_keys: Vec<String>,
}

#[derive(Deserialize)]
struct Vector {
    inputs: Vec<String>,
    witness: String,
    witness_keys: Option<Vec<String>>,
    exit_code: i32,
}

#[test]
fn shared_receipt_witness_vectors() {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/testdata");
    for profile in ["witness-v1", "witness-v2"] {
        let dir = data.join(profile);
        let request: Request =
            serde_json::from_slice(&fs::read(dir.join("request.json")).unwrap()).unwrap();
        let vectors: Vec<Vector> =
            serde_json::from_slice(&fs::read(dir.join("expect.json")).unwrap()).unwrap();
        for vector in vectors {
            let inputs: Vec<_> = vector.inputs.iter().map(|name| dir.join(name)).collect();
            let keys: Vec<_> = vector
                .witness_keys
                .as_ref()
                .unwrap_or(&request.witness_keys)
                .iter()
                .map(|name| dir.join(name))
                .collect();
            let report = verify_witness(
                &inputs,
                &request.receipt_key,
                Some(&dir.join(&vector.witness)),
                &keys,
            );
            assert_eq!(
                report.exit_code, vector.exit_code,
                "{profile}/{}: {report:?}",
                vector.witness
            );
            assert_eq!(report.witness == "verified", vector.exit_code == 0);
        }
    }
}
