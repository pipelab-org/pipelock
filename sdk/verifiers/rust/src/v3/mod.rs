// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//! Receipt v3 verification as specified in `docs/specs/receipt-v3.md`.

mod cutover;
mod decision;
mod history;
mod result;
mod store;
mod wire;
mod witness;

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, BufReader, Read, Write},
    path::{Path, PathBuf},
    sync::OnceLock,
};

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::util::{open_verifier_file, sha256_hex, Result, VerifierError};
use history::Stream;
use result::Document;
pub use result::VerificationResult;
use store::Store;
use wire::{
    check_signature, embedded_key, parse_line, read_line, validated_key, Record, FILE_SUFFIX,
    PROFILE_PREFIX,
};
pub use witness::{verify_witness, WitnessReport};

const MAX_INTEGER: u64 = (1 << 53) - 1;
const OPEN: &str = "stream_open";
const CLOSE: &str = "stream_close";

/// Caller-supplied trust and evidence requirements.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Options {
    pub keys: Vec<String>,
    pub expect_heads: Vec<Head>,
    pub expect_sequences: Vec<Sequence>,
    pub expect_lineage: String,
    pub accept_discontinuities: Vec<String>,
    pub allow_partial_histories: Vec<String>,
    pub allow_prefix: bool,
    pub allow_unpinned: bool,
    pub directory: bool,
    /// Treat one explicitly selected file as v3 regardless of its name.
    pub explicit_v3: bool,
}

/// An independent expected endpoint.
#[derive(Debug, Deserialize)]
pub struct Head {
    pub stream: String,
    pub position: Position,
}

/// An independent expected endpoint sequence.
#[derive(Debug, Deserialize)]
pub struct Sequence {
    pub stream: String,
    pub seq: u64,
}

/// A position identifies the signed record and its sequence.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Position {
    pub record: String,
    pub seq: u64,
}

impl Options {
    fn validate(&self, paths: &[PathBuf]) -> Result<()> {
        if self.explicit_v3 && (self.directory || paths.len() != 1) {
            return Err(input_error("explicit v3 format requires exactly one file"));
        }
        if self.directory && paths.len() != 1 {
            return Err(input_error(
                "directory scope requires exactly one directory",
            ));
        }
        if !self.expect_lineage.is_empty() && !lower_hex(&self.expect_lineage, 32) {
            return Err(input_error(
                "expected lineage must be 32 lowercase hexadecimal characters",
            ));
        }
        if self
            .allow_partial_histories
            .iter()
            .any(|id| !lower_hex(id, 32))
        {
            return Err(input_error(
                "partial history must name a 32-character stream ID",
            ));
        }
        if self.accept_discontinuities.iter().any(|id| !is_digest(id)) {
            return Err(input_error("accepted discontinuity must be a record ID"));
        }
        for head in &self.expect_heads {
            if !lower_hex(&head.stream, 32)
                || head.position.seq > MAX_INTEGER
                || !is_digest(&head.position.record)
            {
                return Err(input_error(
                    "expected head must be stream:seq:sha256:digest",
                ));
            }
        }
        for sequence in &self.expect_sequences {
            if !lower_hex(&sequence.stream, 32) || sequence.seq > MAX_INTEGER {
                return Err(input_error("expected sequence must be stream:seq"));
            }
        }
        Ok(())
    }
}

fn parse_sequence(text: &str) -> Option<Sequence> {
    let (stream, number) = text.split_once(':')?;
    let seq: u64 = number.parse().ok()?;
    (lower_hex(stream, 32) && seq <= MAX_INTEGER && number == seq.to_string()).then(|| Sequence {
        stream: stream.into(),
        seq,
    })
}

fn parse_head(text: &str) -> Option<Head> {
    let (sequence, digest) = text.split_once(":sha256:")?;
    let sequence = parse_sequence(sequence)?;
    let record = format!("sha256:{digest}");
    is_digest(&record).then_some(Head {
        stream: sequence.stream,
        position: Position {
            record,
            seq: sequence.seq,
        },
    })
}

fn registry() -> &'static Value {
    // Runtime sections of sdk/receipt-v3/registry.json, vendored for cargo
    // install. The conformance test compares every section with its source.
    static REGISTRY: OnceLock<Value> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        serde_json::from_str(include_str!("registry.json")).expect("embedded v3 registry")
    })
}

fn input_error(message: impl Into<String>) -> VerifierError {
    VerifierError::Runtime(message.into())
}

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

fn lower_hex(text: &str, width: usize) -> bool {
    text.len() == width
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn is_digest(id: &str) -> bool {
    id.strip_prefix("sha256:")
        .is_some_and(|hex| lower_hex(hex, 64))
}

#[derive(Default)]
struct InputFile {
    path: PathBuf,
    stream: String,
    start: Option<u64>,
    code: Option<&'static str>,
}

fn identify(name: &str) -> Option<InputFile> {
    let prefix = name.strip_suffix(".jsonl")?;
    let (_, version) = prefix.rsplit_once(".receipt-v")?;
    if version.is_empty() || !version.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut file = InputFile::default();
    if version != "3" {
        file.code = Some("UNKNOWN_PROFILE");
    } else if let Some((id, number)) = name
        .strip_suffix(FILE_SUFFIX)
        .and_then(|base| base.split_once('-'))
        .filter(|(id, seq)| {
            lower_hex(id, 32) && seq.len() == 16 && seq.bytes().all(|b| b.is_ascii_digit())
        })
    {
        file.stream = id.into();
        file.start = number.parse().ok();
    } else {
        file.code = Some("FILE_LAYOUT");
    }
    Some(file)
}

fn open(path: &Path) -> Result<fs::File> {
    open_verifier_file(path)
}

// A basename that is not valid UTF-8 keeps its ASCII profile suffix; the
// replacement character only changes the stem, which no layout accepts.
fn name(path: &Path) -> Cow<'_, str> {
    path.file_name()
        .map(|name| name.to_string_lossy())
        .unwrap_or_default()
}

fn has_profile(path: &Path) -> Result<bool> {
    let mut file = open(path)?;
    let mut bytes = [0; PROFILE_PREFIX.len()];
    match file.read_exact(&mut bytes) {
        Ok(()) => Ok(bytes == PROFILE_PREFIX),
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(err) => Err(input_error(format!("read evidence prefix: {err}"))),
    }
}

fn nested_receipt_profile(root: &Path) -> Result<Option<PathBuf>> {
    // Symlinks are not directories (DirEntry::file_type does not follow them),
    // so the walk stays on the tree the caller named. A profile-shaped symlink
    // still claims its parent directory.
    let mut pending = Vec::new();
    for entry in
        fs::read_dir(root).map_err(|err| input_error(format!("read evidence directory: {err}")))?
    {
        let entry = entry.map_err(|err| input_error(format!("read evidence directory: {err}")))?;
        let kind = entry
            .file_type()
            .map_err(|err| input_error(format!("stat evidence path: {err}")))?;
        if kind.is_dir() {
            pending.push(entry.path());
        }
    }
    let mut seen = BTreeSet::new();
    while let Some(path) = pending.pop() {
        if !seen.insert(path.clone()) {
            continue;
        }
        for entry in fs::read_dir(&path)
            .map_err(|err| input_error(format!("read evidence directory: {err}")))?
        {
            let entry =
                entry.map_err(|err| input_error(format!("read evidence directory: {err}")))?;
            let kind = entry
                .file_type()
                .map_err(|err| input_error(format!("stat evidence path: {err}")))?;
            let child = entry.path();
            if kind.is_dir() {
                pending.push(child);
                continue;
            }
            let child_name = name(&child);
            if identify(&child_name).is_some()
                || (kind.is_file() && cutover::candidate(&child_name) && has_profile(&child)?)
            {
                return Ok(Some(path));
            }
        }
    }
    Ok(None)
}

/// Tests whether a filename or evidence prefix claims the v3 or later profile.
pub fn claims_input(path: &Path) -> Result<bool> {
    if identify(&name(path)).is_some() {
        return Ok(true);
    }
    has_profile(path)
}

#[derive(Default)]
struct Discovery {
    files: Vec<InputFile>,
    old: Vec<PathBuf>,
    inventories: BTreeMap<String, Vec<PathBuf>>,
    ignored: usize,
}

fn is_receipt_head_witness(name: &str) -> bool {
    name.strip_prefix("receipt-witness-")
        .and_then(|rest| rest.strip_suffix(".json"))
        .and_then(|rest| rest.split_once('-'))
        .is_some_and(|(format, digest)| {
            matches!(format, "legacy" | "v3" | "group") && lower_hex(digest, 64)
        })
}

fn discover(paths: &[PathBuf], options: &Options) -> Result<Discovery> {
    let mut found = Discovery::default();
    let paths = if options.directory {
        let dir = paths[0]
            .canonicalize()
            .map_err(|e| input_error(format!("resolve evidence directory: {e}")))?;
        let mut selected = BTreeSet::new();
        let entries =
            fs::read_dir(&dir).map_err(|e| input_error(format!("read evidence directory: {e}")))?;
        for entry in entries {
            let entry = entry.map_err(|e| input_error(format!("read evidence directory: {e}")))?;
            let path = entry.path();
            let name = name(&path);
            if identify(&name).is_none() && cutover::candidate(&name) {
                let kind = entry
                    .file_type()
                    .map_err(|e| input_error(format!("stat evidence path: {e}")))?;
                if name != "ael" && !kind.is_file() {
                    return Err(input_error(format!(
                        "evidence path is not a regular file: {}",
                        path.display()
                    )));
                }
                found.old.push(path);
                continue;
            }
            if identify(&name).is_some()
                || cutover::inventory_id(&name).is_some()
                || cutover::candidate(&name)
            {
                let kind = entry
                    .file_type()
                    .map_err(|e| input_error(format!("stat evidence path: {e}")))?;
                if !kind.is_file() {
                    return Err(input_error(format!(
                        "evidence path is not a regular file: {}",
                        path.display()
                    )));
                }
                selected.insert(path);
            } else if !is_receipt_head_witness(&name) {
                found.ignored += 1;
            }
        }
        if let Some(nested) = nested_receipt_profile(&dir)? {
            return Err(input_error(format!(
                "receipt profile in {} is outside this directory verification; run 'pipelock verify-receipt --chain {}' with the trusted signer key",
                nested.display(),
                nested.display()
            )));
        }
        selected
    } else {
        for path in paths {
            let _ = open(path)?;
        }
        paths.iter().cloned().collect()
    };
    let named_v3 = !options.directory
        && !options.explicit_v3
        && paths.iter().any(|path| identify(&name(path)).is_some());
    for path in paths {
        if let Some(id) = cutover::inventory_id(&name(&path)).filter(|_| !options.explicit_v3) {
            found.inventories.entry(id).or_default().push(path);
        } else if let Some(file) = identify(&name(&path)) {
            found.files.push(InputFile { path, ..file });
        } else if options.explicit_v3 {
            found.files.push(InputFile {
                path,
                ..InputFile::default()
            });
        } else if named_v3 || cutover::candidate(&name(&path)) {
            found.old.push(path);
        } else if has_profile(&path)? {
            found.files.push(InputFile {
                path,
                code: Some("V3_CONTENT_UNCLAIMED"),
                ..InputFile::default()
            });
        } else {
            found.old.push(path);
        }
    }
    Ok(found)
}

struct Verifier<'a> {
    options: &'a Options,
    doc: Document,
    keys: BTreeMap<String, Option<VerifyingKey>>,
    pinned: BTreeSet<String>,
    used: BTreeSet<String>,
    store: Store,
    streams: BTreeMap<String, Stream>,
    histories: BTreeMap<String, Vec<String>>,
}

/// Verifies presented paths and returns both the full document and its normative projection.
///
/// Set `Options::directory` for a one-directory invocation. File order has no
/// effect on the result. Files with a v3 or later claim stay on the v3 path
/// even when they are malformed.
pub fn verify_paths(paths: &[PathBuf], options: &Options) -> Result<VerificationResult> {
    verify_paths_with_position(paths, options, None).map(|(result, _)| result)
}

fn verify_paths_with_position(
    paths: &[PathBuf],
    options: &Options,
    position: Option<&witness::WitnessHead>,
) -> Result<(VerificationResult, bool)> {
    options.validate(paths)?;
    let found = discover(paths, options)?;
    let mut keys = BTreeMap::new();
    for key in &options.keys {
        if !lower_hex(key, 64) {
            return Err(input_error(
                "key must be 64 lowercase hexadecimal characters",
            ));
        }
        let raw: [u8; 32] = hex::decode(key).unwrap().try_into().unwrap();
        keys.insert(digest(&raw), validated_key(raw));
    }
    let pinned = keys.keys().cloned().collect();
    let mut verifier = Verifier {
        options,
        doc: Document::new(options, found.ignored),
        keys,
        pinned,
        used: BTreeSet::new(),
        store: Store::new()?,
        streams: BTreeMap::new(),
        histories: BTreeMap::new(),
    };
    for file in &found.files {
        verifier.discover_key(file)?;
    }
    verifier.stage_files(&found.files)?;
    verifier.verify_streams()?;
    verifier.verify_succession()?;
    let empty_inventory = digest(b"{\"chains\":[],\"v\":1}");
    let host = !found.files.is_empty()
        && (!found.old.is_empty()
            || found.inventories.keys().any(|id| id != &empty_inventory)
            || verifier.streams.values().any(|stream| {
                stream
                    .body
                    .as_ref()
                    .and_then(|body| body.legacy_cutover.as_ref())
                    .is_some_and(|cutover| cutover.inventory != empty_inventory)
            }));

    if found.files.is_empty() && options.directory {
        verifier.doc.ignored += found.old.len();
    } else if found.files.is_empty() && !found.old.is_empty() {
        verifier.doc.add_code("UNRECOGNIZED_FILE", "");
    }
    let cutover_ends = if host {
        verifier.doc.add_code("USE_HOST_VERIFIER", "");
        BTreeMap::new()
    } else {
        verifier.verify_empty_cutover(&found)?
    };
    verifier.appraise_decisions()?;
    verifier.check_expectations(&cutover_ends);
    if found.files.is_empty() {
        if !verifier.doc.legacy.is_empty() {
            return Err(input_error(
                "legacy-only evidence requires the legacy verification path",
            ));
        }
        if verifier.doc.findings.is_empty() {
            verifier.doc.add_code("NO_EVIDENCE", "");
        }
    }
    let matched = match position {
        Some(head) => head.matches(&verifier)?,
        None => false,
    };
    Ok((verifier.doc.finish(options, verifier.used), matched))
}

#[derive(Default)]
struct FileState {
    stream: String,
    start: i128,
    last: Option<Record>,
    broken: bool,
    after_damage: bool,
}

impl Verifier<'_> {
    fn discover_key(&mut self, input: &InputFile) -> Result<()> {
        if input.code.is_some() || input.start.is_some_and(|seq| seq > 0) {
            return Ok(());
        }
        let mut reader = BufReader::new(open(&input.path)?);
        let mut line = Vec::new();
        if read_line(&mut reader, &mut line)
            .map_err(|e| input_error(format!("read opening record: {e}")))?
        {
            if let Ok(envelope) = parse_line(&line) {
                let record = envelope.record;
                if record.seq == 0 && record.kind == OPEN {
                    if let Some(raw) =
                        embedded_key(&record).filter(|key| digest(key) == record.signer)
                    {
                        self.keys
                            .entry(record.signer)
                            .or_insert_with(|| validated_key(raw));
                    }
                }
            }
        }
        Ok(())
    }

    fn stage_files(&mut self, inputs: &[InputFile]) -> Result<()> {
        let mut last_starts = BTreeMap::new();
        let mut tails = Vec::new();
        let mut line = Vec::new();
        for input in inputs {
            if let Some(code) = input.code {
                self.doc.add_code(code, &input.stream);
                continue;
            }
            let mut reader = BufReader::new(open(&input.path)?);
            let mut state = FileState {
                stream: input.stream.clone(),
                start: input.start.map_or(-1, i128::from),
                ..FileState::default()
            };
            let mut offset = 0;
            while read_line(&mut reader, &mut line)
                .map_err(|e| input_error(format!("read receipt file: {e}")))?
            {
                if !self.stage_line(&line, &mut state, offset)? {
                    state.broken = true;
                    state.after_damage = true;
                }
                offset += 1;
            }
            if let Some(last) = state.last {
                let max = last_starts.entry(state.stream).or_insert(state.start);
                *max = (*max).max(state.start);
                if !line.is_empty() {
                    tails.push((state.start, last));
                }
            } else if !state.broken {
                self.doc.add_code("FILE_LAYOUT", &state.stream);
            }
        }
        for (start, last) in tails {
            if last.kind == CLOSE {
                self.doc.add_record("DATA_AFTER_CLOSE", &last);
            } else if start < last_starts[&last.stream] {
                self.doc.add_code("FILE_LAYOUT", &last.stream);
            } else {
                self.doc.add_record("TORN_TAIL", &last);
            }
        }
        Ok(())
    }

    fn stage_line(&mut self, line: &[u8], state: &mut FileState, offset: i128) -> Result<bool> {
        let verified = parse_line(line).and_then(|envelope| {
            let key = self
                .keys
                .get(&envelope.record.signer)
                .and_then(Option::as_ref);
            check_signature(&envelope, key)?;
            Ok(envelope.record)
        });
        let mut record = match verified {
            Ok(record) => record,
            Err(code) => {
                self.doc.add_code(code, &state.stream);
                return Ok(false);
            }
        };
        self.used.insert(record.signer.clone());
        if state.last.is_none() {
            if offset == 0
                && state.start >= 0
                && (state.stream != record.stream || state.start != i128::from(record.seq))
            {
                self.doc.add_record("FILE_LAYOUT", &record);
                return Ok(false);
            }
            if state.start < 0 && state.stream.is_empty() {
                state.stream.clone_from(&record.stream);
                state.start = i128::from(record.seq) - offset;
            }
        }
        if record.stream != state.stream
            || (!state.broken && i128::from(record.seq) != state.start + offset)
        {
            self.doc.add_record("STREAM_ORDER", &record);
            return Ok(false);
        }
        if let Some(last) = &state.last {
            if last.kind == CLOSE {
                self.doc.add_record("DATA_AFTER_CLOSE", &record);
                return Ok(false);
            }
        }
        if !state.broken
            && record.seq != 0
            && (record.kind == OPEN
                || state
                    .last
                    .as_ref()
                    .is_some_and(|last| record.prev != last.id || record.signer != last.signer))
        {
            self.doc.add_record("STREAM_ORDER", &record);
            return Ok(false);
        }
        wire::check_body(&mut record);
        record.after_damage = state.after_damage;
        self.streams.entry(state.stream.clone()).or_default();
        self.store.insert(&record)?;
        record.body = Value::Null;
        record.prev.clear();
        record.ts.clear();
        state.last = Some(record);
        state.after_damage = false;
        Ok(true)
    }
}

pub(crate) fn run(args: &[String]) -> Result<i32> {
    run_cli(args).map_err(|err| input_error(err.to_string().replace(['\r', '\n'], " ")))
}

fn run_cli(args: &[String]) -> Result<i32> {
    let (mut options, mut paths, mut projection) = (Options::default(), Vec::new(), false);
    let (mut claims, mut flags) = (false, 0usize);
    let (mut witness, mut witness_keys) = (None, Vec::new());
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--" {
            paths.extend(args.map(PathBuf::from));
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            paths.push(PathBuf::from(arg));
            continue;
        }
        let (flag, inline) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(flag, value)| (flag, Some(value)));
        let mut value = || {
            inline
                .or_else(|| {
                    args.next()
                        .map(String::as_str)
                        .filter(|value| !value.starts_with("--"))
                })
                .ok_or_else(|| input_error(format!("{flag} requires a value")))
        };
        flags += 1;
        match flag {
            "-h" | "--help" if inline.is_none() => {
                print!(
                    "Usage: pipelock-verifier-rs v3 [OPTIONS] [PATH ...]\n\
                     \nOptions:\n\
                       --key KEY                      Trust a signer key (repeatable)\n\
                       --allow-unpinned               Accept unpinned signers\n\
                       --allow-prefix                 Accept a verified prefix\n\
                       --accept-discontinuity VALUE   Accept a specified discontinuity\n\
                       --allow-partial-history VALUE  Accept a specified partial history\n\
                       --expect-lineage ID            Require the specified lineage\n\
                       --expect-head STREAM:SEQ:ID    Require a stream head\n\
                       --expect-seq STREAM:SEQ        Require a stream sequence\n\
                       --format v3                   Select receipt v3 explicitly\n\
                       --output result|projection     Select the JSON document\n\
                       --claims                      Test whether one file claims v3\n\
                       -h, --help                    Show this help\n"
                );
                return Ok(0);
            }
            "--claims" if inline.is_none() => claims = true,
            "--witness" => witness = Some(PathBuf::from(value()?)),
            "--witness-key" => witness_keys.push(PathBuf::from(value()?)),
            "--allow-unpinned" if inline.is_none() => options.allow_unpinned = true,
            "--allow-prefix" if inline.is_none() => options.allow_prefix = true,
            "--accept-discontinuity" => options.accept_discontinuities.push(value()?.into()),
            "--allow-partial-history" => options.allow_partial_histories.push(value()?.into()),
            "--expect-lineage" => options.expect_lineage = value()?.into(),
            "--key" => options.keys.push(value()?.into()),
            "--expect-head" => options
                .expect_heads
                .push(parse_head(value()?).ok_or_else(|| {
                    input_error("expected head must be stream:seq:sha256:digest")
                })?),
            "--expect-seq" => options.expect_sequences.push(
                parse_sequence(value()?)
                    .ok_or_else(|| input_error("expected sequence must be stream:seq"))?,
            ),
            "--format" if value()? == "v3" => options.explicit_v3 = true,
            "--format" => return Err(input_error("expected format v3")),
            "--output" => {
                projection = match value()? {
                    "result" => false,
                    "projection" => true,
                    _ => return Err(input_error("expected output result or projection")),
                }
            }
            _ => return Err(input_error(format!("unknown v3 option {flag}"))),
        }
    }
    if witness.is_some() || !witness_keys.is_empty() {
        if options.keys.len() != 1
            || claims
            || projection
            || options.explicit_v3
            || options.allow_prefix
            || options.allow_unpinned
            || !options.expect_heads.is_empty()
            || !options.expect_sequences.is_empty()
            || !options.expect_lineage.is_empty()
            || !options.accept_discontinuities.is_empty()
            || !options.allow_partial_histories.is_empty()
        {
            return Err(input_error(
                "witness verification requires exactly one receipt pin and its own verification options",
            ));
        }
        let result = verify_witness(&paths, &options.keys[0], witness.as_deref(), &witness_keys);
        println!(
            "{}",
            serde_json::to_string(&result).map_err(|e| input_error(e.to_string()))?
        );
        return Ok(result.exit_code);
    }
    if claims {
        if flags != 1 || paths.len() != 1 {
            return Err(input_error(
                "v3 --claims requires one path and no other options",
            ));
        }
        let _ = open(&paths[0])?;
        println!("{}", claims_input(&paths[0])?);
        return Ok(0);
    }
    // A zero-file evidence set is supported by the library and the corpus CLI.
    options.directory = paths.len() == 1 && paths[0].is_dir();
    let result = verify_paths(&paths, &options)?;
    if result.needs_host {
        eprintln!("Use pipelock verify-receipt --chain <dir> for this evidence.");
    }
    let mut stdout = io::stdout().lock();
    let output = if projection {
        result.projection()
    } else {
        result.json()
    };
    stdout
        .write_all(output)
        .and_then(|()| stdout.write_all(b"\n"))
        .map_err(|err| input_error(format!("write verification result: {err}")))?;
    Ok(result.exit_code())
}

#[cfg(test)]
mod explicit_inventory_test {
    use super::*;

    #[test]
    fn explicit_v3_treats_inventory_name_as_stream() {
        let dir = std::env::temp_dir().join(format!("v3-explicit-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join(format!("receipt-v3-cutover-{}.json", "a".repeat(64)));
        fs::write(&path, b"").unwrap();
        let options = Options {
            explicit_v3: true,
            ..Options::default()
        };
        let found = discover(std::slice::from_ref(&path), &options).unwrap();
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
        assert_eq!(found.files.len(), 1);
        assert!(found.inventories.is_empty());
    }
}

#[cfg(test)]
mod tail_metadata_test {
    use super::*;
    use std::io::BufRead;

    #[test]
    fn staged_file_retains_only_tail_metadata() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../conformance/testdata/v3/g04-absent-max-write-error-pin/11111111111111111111111111111111-0000000000000000.receipt-v3.jsonl");
        if !path.exists() {
            return;
        }
        let input = InputFile {
            path: path.clone(),
            ..identify(&name(&path)).unwrap()
        };
        let options = Options::default();
        let mut verifier = Verifier {
            options: &options,
            doc: Document::new(&options, 0),
            keys: BTreeMap::new(),
            pinned: BTreeSet::new(),
            used: BTreeSet::new(),
            store: Store::new().unwrap(),
            streams: BTreeMap::new(),
            histories: BTreeMap::new(),
        };
        verifier.discover_key(&input).unwrap();
        let mut line = Vec::new();
        BufReader::new(open(&path).unwrap())
            .read_until(b'\n', &mut line)
            .unwrap();
        let mut state = FileState {
            stream: input.stream,
            start: 0,
            ..FileState::default()
        };
        assert!(verifier.stage_line(&line, &mut state, 0).unwrap());
        let last = state.last.unwrap();
        assert!(last.body.is_null());
        assert!(last.prev.is_empty());
        assert!(last.ts.is_empty());
    }
}
#[cfg(test)]
mod core_directory_test {
    use super::*;

    #[test]
    fn lone_old_entries_use_host() {
        let name = "11111111111111111111111111111111-0000000000000000.receipt-v3.jsonl";
        let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../conformance/testdata/v3/g04-absent-max-write-error-pin")
            .join(name);
        if !source.exists() {
            return;
        }
        for extra in ["chain-link-alone.json", "ael"] {
            let dir = std::env::temp_dir().join(format!("v3-core-{}-{extra}", std::process::id()));
            fs::create_dir(&dir).unwrap();
            fs::copy(&source, dir.join(name)).unwrap();
            if extra == "ael" {
                fs::create_dir(dir.join(extra)).unwrap();
            } else {
                fs::write(dir.join(extra), b"{}").unwrap();
            }
            let result = verify_paths(
                std::slice::from_ref(&dir),
                &Options {
                    directory: true,
                    allow_unpinned: true,
                    ..Options::default()
                },
            )
            .unwrap();
            fs::remove_dir_all(dir).unwrap();
            let value: Value = serde_json::from_slice(result.json()).unwrap();
            assert!(
                value["findings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|f| f["code"] == "USE_HOST_VERIFIER"),
                "{extra}"
            );
        }
    }
}

#[cfg(test)]
mod witness_sidecar_tests {
    use super::{discover, is_receipt_head_witness, Options};
    use std::fs;

    #[test]
    fn recognizes_receipt_head_witness_sidecars() {
        let hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        for kind in ["legacy", "v3", "group"] {
            assert!(is_receipt_head_witness(&format!(
                "receipt-witness-{kind}-{hex64}.json"
            )));
        }
        assert!(!is_receipt_head_witness(
            "receipt-witness-other-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.json"
        ));
        assert!(!is_receipt_head_witness("receipt-witness-v3-short.json"));
        assert!(!is_receipt_head_witness(
            "receipt-witness-v3-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.txt"
        ));
        assert!(!is_receipt_head_witness("notes.json"));
    }

    #[test]
    fn directory_discover_does_not_count_witness_sidecars_as_ignored() {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).expect("random dir suffix");
        let dir = std::env::temp_dir().join(format!("pipelock-rs-sidecar-{}", hex::encode(rnd)));
        fs::create_dir_all(&dir).expect("create temp dir");
        let hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        for kind in ["legacy", "v3", "group"] {
            fs::write(
                dir.join(format!("receipt-witness-{kind}-{hex64}.json")),
                b"{}",
            )
            .expect("write sidecar");
        }
        let opts = Options {
            directory: true,
            ..Options::default()
        };
        let found =
            discover(std::slice::from_ref(&dir), &opts).expect("discover with sidecars only");
        assert_eq!(
            found.ignored, 0,
            "valid witness sidecars must not count as ignored"
        );

        fs::write(
            dir.join(format!("receipt-witness-other-{hex64}.json")),
            b"{}",
        )
        .expect("write near-miss");
        let found_after =
            discover(std::slice::from_ref(&dir), &opts).expect("discover with near-miss");
        assert_eq!(
            found_after.ignored, 1,
            "near-miss filename must still count as ignored"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
