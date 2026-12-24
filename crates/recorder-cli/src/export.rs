use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use recorder_core::pack::{PackHeader, PackSigningKey, PackSigningKeys, PackTally};
use recorder_core::row::{Agent, RowContext, RowError, predates_keyed_fingerprints};
use recorder_core::time::Timestamp;
use recorder_crypto::digest::fips_module_active;
use recorder_store::home::RecorderHome;
use recorder_store::keys::{FileKeyStore, KeyStore};
use recorder_store::log::{EventLog, LogRecord};
use serde::Serialize;

use crate::config::Config;
use crate::error::CliError;
use crate::ui::{Look, Mark};
use crate::{claude, identity};

const LOCK_WAIT: Duration = Duration::from_secs(30);
const PACK_MODE: u32 = 0o600;
const TEMPORARY_SUFFIX: &str = ".scrutari-tmp";
const EMITTER: &str = concat!("scrutari-recorder/", env!("CARGO_PKG_VERSION"));
const CRYPTO_BACKEND: &str = "aws-lc-rs";

#[derive(Debug, thiserror::Error)]
pub(crate) enum ExportError {
    #[error("{} already exists; choose another file name", .0.display())]
    Exists(PathBuf),
    #[error("the log has no rows yet, so there is nothing to export")]
    Empty,
    #[error("an anchor was signed by key {0}, which is not in the key store")]
    UnknownKey(String),
    #[error(
        "{count} entries were written by an older version and hold recorded text or an unkeyed hash, so this log is not exported; to start a new log, move {} aside",
        .log_dir.display()
    )]
    OlderRows { count: u64, log_dir: PathBuf },
    #[error("entry {chain_seq} of the log could not be checked for recorded text: {source}")]
    UnreadableRow {
        chain_seq: i64,
        #[source]
        source: RowError,
    },
    #[error("could not {action} {}: {source}", .path.display())]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("a pack record could not be encoded: {0}")]
    Encode(#[from] serde_json::Error),
}

fn failed(action: &'static str, path: &Path) -> impl FnOnce(io::Error) -> ExportError {
    let path = path.to_path_buf();
    move |source| ExportError::Io {
        action,
        path,
        source,
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ExportRequest {
    pub(crate) home: RecorderHome,
    pub(crate) out: PathBuf,
    pub(crate) user: String,
    pub(crate) host: String,
    pub(crate) now: Timestamp,
    pub(crate) user_home: Option<PathBuf>,
    pub(crate) look: Look,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Exported {
    rows: u64,
    anchors: u64,
    bytes: u64,
}

pub(crate) fn export(out: &Path) -> Result<(), CliError> {
    let request = ExportRequest {
        home: RecorderHome::from_environment()?,
        out: out.to_path_buf(),
        user: identity::user_name(),
        host: identity::host_name(),
        now: identity::now(),
        user_home: claude::user_home(),
        look: Look::detect(),
    };
    run_export(&request, &mut io::stdout())
}

pub(crate) fn run_export(request: &ExportRequest, out: &mut impl Write) -> Result<(), CliError> {
    let look = request.look;
    if fs::symlink_metadata(&request.out).is_ok() {
        return Err(ExportError::Exists(request.out.clone()).into());
    }
    if !request.home.root().is_dir() {
        return Err(ExportError::Empty.into());
    }
    let mut temporary_name = request.out.as_os_str().to_owned();
    temporary_name.push(TEMPORARY_SUFFIX);
    let temporary = PathBuf::from(temporary_name);
    let exported = write_pack(request, &temporary).and_then(|exported| {
        fs::rename(&temporary, &request.out).map_err(failed("replace", &request.out))?;
        Ok(exported)
    });
    let exported = match exported {
        Ok(exported) => exported,
        Err(error) => {
            let _ = fs::remove_file(&temporary);
            return Err(error);
        }
    };

    let location = look.path(&request.out, request.user_home.as_deref());
    let detail = format!(
        "{} rows and {} anchors, {} bytes, in {location}",
        exported.rows, exported.anchors, exported.bytes
    );
    let mut text = look.banner();
    text.push_str(&look.item(Mark::Done, "Pack", &detail));
    let check = look.command(&format!("scrutari-verify --pack {}", request.out.display()));
    text.push_str(&look.closing(&format!(
        "Every entry is covered by a signature and none holds recorded text. Check the pack with {check}."
    )));
    out.write_all(text.as_bytes())?;
    Ok(out.flush()?)
}

fn write_line(writer: &mut impl Write, record: &impl Serialize) -> Result<u64, ExportError> {
    let mut line = serde_json::to_vec(record)?;
    line.push(b'\n');
    writer.write_all(&line).map_err(|source| ExportError::Io {
        action: "write",
        path: PathBuf::from("the pack"),
        source,
    })?;
    Ok(u64::try_from(line.len()).unwrap_or(u64::MAX))
}

fn create_pack_file(path: &Path) -> Result<File, ExportError> {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(failed("remove", path)(error)),
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(PACK_MODE)
        .open(path)
        .map_err(failed("create", path))
}

fn copy_log(
    request: &ExportRequest,
    config: &Config,
    keys: &FileKeyStore,
    writer: &mut impl Write,
) -> Result<(PackTally, u64), CliError> {
    let context = RowContext {
        timestamp: request.now,
        agent: Agent::Recorder,
        session: String::new(),
        user: request.user.clone(),
        host: request.host.clone(),
        cwd: String::new(),
    };
    let mut tally = PackTally::default();
    let mut bytes: u64 = 0;
    let mut older_rows: u64 = 0;
    let mut unreadable = None;
    EventLog::new(&request.home, keys, config.log_config(LOCK_WAIT)).export(
        &context,
        &mut |line, record| {
            match record {
                LogRecord::Row(row) => {
                    match predates_keyed_fingerprints(&row.canonical) {
                        Ok(false) => {}
                        Ok(true) => older_rows = older_rows.saturating_add(1),
                        Err(source) => {
                            unreadable.get_or_insert((row.chain_seq, source));
                        }
                    }
                    tally.row(row);
                }
                LogRecord::Anchor(anchor) => tally.anchor(anchor),
            }
            if older_rows > 0 || unreadable.is_some() {
                return Ok(());
            }
            bytes = bytes.saturating_add(u64::try_from(line.len()).unwrap_or(u64::MAX));
            writer.write_all(line)
        },
    )?;
    if let Some((chain_seq, source)) = unreadable {
        return Err(ExportError::UnreadableRow { chain_seq, source }.into());
    }
    if older_rows > 0 {
        return Err(ExportError::OlderRows {
            count: older_rows,
            log_dir: request.home.log_dir(),
        }
        .into());
    }
    Ok((tally, bytes))
}

fn write_pack(request: &ExportRequest, temporary: &Path) -> Result<Exported, CliError> {
    let config = Config::load(&request.home.config_path())?;
    let keys = FileKeyStore::new(request.home.keys_dir());
    let public_keys = keys.public_keys()?;
    let mut writer = BufWriter::new(create_pack_file(temporary)?);

    let header = PackHeader::new(
        EMITTER.to_owned(),
        request.now.to_rfc3339(),
        CRYPTO_BACKEND.to_owned(),
        fips_module_active(),
    );
    let signing_keys = PackSigningKeys {
        keys: public_keys
            .iter()
            .map(|key| {
                PackSigningKey::new(
                    key.key_id.clone(),
                    key.sig_alg.as_str().to_owned(),
                    key.public_key_hex.clone(),
                )
            })
            .collect(),
    };
    let mut bytes = write_line(&mut writer, &header)?;
    bytes = bytes.saturating_add(write_line(&mut writer, &signing_keys)?);

    let (tally, copied) = copy_log(request, &config, &keys, &mut writer)?;
    bytes = bytes.saturating_add(copied);

    let manifest = tally.manifest().ok_or(ExportError::Empty)?;
    let unknown = tally
        .signing_key_ids()
        .iter()
        .find(|key_id| !public_keys.iter().any(|key| key.key_id == **key_id));
    if let Some(key_id) = unknown {
        return Err(ExportError::UnknownKey(key_id.clone()).into());
    }
    bytes = bytes.saturating_add(write_line(&mut writer, &manifest)?);
    let file = writer
        .into_inner()
        .map_err(|error| failed("write", temporary)(error.into_error()))?;
    file.sync_all().map_err(failed("sync", temporary))?;
    Ok(Exported {
        rows: manifest.counts.rows,
        anchors: manifest.counts.anchors,
        bytes,
    })
}

#[cfg(test)]
mod tests {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::time::Instant;

    use recorder_core::chain::append;
    use recorder_crypto::digest::AwsLcSha256;
    use recorder_crypto::key::SigAlg;
    use recorder_store::keys::{FileKeyStore, KeyStore};
    use serde_json::Value;

    use super::{ExportError, ExportRequest, run_export};
    use crate::cli::AgentName;
    use crate::error::CliError;
    use crate::hook::{Surroundings, handle};
    use crate::identity;
    use crate::testing::{TestDir, kept_details};
    use crate::ui::Look;

    const SESSION: [&str; 5] = [
        r#"{"session_id":"abc123","cwd":"/repo","hook_event_name":"SessionStart","source":"startup"}"#,
        r#"{"session_id":"abc123","cwd":"/repo","hook_event_name":"UserPromptSubmit","prompt":"run the tests"}"#,
        r#"{"session_id":"abc123","cwd":"/repo","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"npm test"},"tool_use_id":"toolu_01"}"#,
        r#"{"session_id":"abc123","cwd":"/repo","hook_event_name":"PostToolUse","tool_name":"Bash","tool_response":{"stdout":"ok"},"tool_use_id":"toolu_01"}"#,
        r#"{"session_id":"abc123","cwd":"/repo","hook_event_name":"SessionEnd","reason":"other"}"#,
    ];

    fn record(scratch: &TestDir, events: &[&str]) {
        let surroundings = Surroundings {
            user: "dev".to_owned(),
            host: "mac".to_owned(),
            claude_dir: None,
            user_home: None,
        };
        for event in events {
            let mut input = event.as_bytes();
            handle(
                &scratch.home(),
                AgentName::ClaudeCode,
                &surroundings,
                &mut input,
                Instant::now(),
            );
        }
    }

    fn request(scratch: &TestDir, name: &str) -> ExportRequest {
        ExportRequest {
            home: scratch.home(),
            out: scratch.path().join(name),
            user: "dev".to_owned(),
            host: "mac".to_owned(),
            now: identity::now(),
            user_home: None,
            look: Look::Plain,
        }
    }

    fn export(request: &ExportRequest) -> Result<String, CliError> {
        let mut out = Vec::new();
        run_export(request, &mut out)?;
        Ok(String::from_utf8(out).unwrap())
    }

    fn records(path: &Path) -> Vec<Value> {
        let text = fs::read_to_string(path).unwrap();
        assert!(text.ends_with('\n'));
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn kinds(records: &[Value]) -> Vec<&str> {
        records
            .iter()
            .map(|record| record["record"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn a_recorded_session_exports_as_one_pack_in_log_order() {
        let scratch = TestDir::new();
        record(&scratch, &SESSION);
        let request = request(&scratch, "pack.jsonl");
        let summary = export(&request).unwrap();
        assert!(summary.starts_with("Pack: 5 rows and 2 anchors, "));
        assert!(summary.contains("scrutari-verify --pack "));
        assert_eq!(
            fs::metadata(&request.out).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!scratch.path().join("pack.jsonl.scrutari-tmp").exists());

        let pack = records(&request.out);
        assert_eq!(
            kinds(&pack),
            [
                "header",
                "signing_keys",
                "chain_row",
                "chain_anchor",
                "chain_row",
                "chain_row",
                "chain_row",
                "chain_row",
                "chain_anchor",
                "manifest"
            ]
        );
        let header = &pack[0];
        assert_eq!(header["profile"], "chain/v1");
        assert_eq!(header["table"], "agent_events");
        assert_eq!(
            header["emitter"],
            concat!("scrutari-recorder/", env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(header["fips_module"], false);
        let key_id = pack[1]["keys"][0]["key_id"].as_str().unwrap();
        assert_eq!(pack[1]["keys"][0]["sig_alg"], "ML-DSA-87");
        assert_eq!(pack[3]["signing_key_id"], key_id);
        let manifest = pack.last().unwrap();
        assert_eq!(manifest["counts"]["rows"], 5);
        assert_eq!(manifest["counts"]["anchors"], 2);
        assert_eq!(manifest["seq_range"], serde_json::json!([1, 5]));
        assert_eq!(manifest["unanchored_tail"], 0);
        assert_eq!(manifest["signing_key_ids"], serde_json::json!([key_id]));

        let again = ExportRequest {
            out: scratch.path().join("again.jsonl"),
            ..request.clone()
        };
        export(&again).unwrap();
        let rows = |records: &[Value]| -> Vec<Value> {
            records
                .iter()
                .filter(|record| record["record"] != "header")
                .cloned()
                .collect()
        };
        assert_eq!(rows(&records(&again.out)), rows(&pack));
    }

    #[test]
    fn a_credential_that_no_redaction_rule_matches_never_reaches_the_pack() {
        let scratch = TestDir::new();
        let in_a_prompt = ["tangerine", "-battery-", "staple"].concat();
        let in_a_command = ["Zx81", "-Ham-Radio-", "77"].concat();
        let in_a_file = ["pg", "-Winter-", "4411"].concat();
        let secrets = [&in_a_prompt, &in_a_command, &in_a_file];
        let events = [
            SESSION[0].to_owned(),
            format!(
                r#"{{"session_id":"abc123","cwd":"/repo","hook_event_name":"UserPromptSubmit","prompt":"log in to staging as deploy with {in_a_prompt}"}}"#
            ),
            format!(
                r#"{{"session_id":"abc123","cwd":"/repo","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{{"command":"curl -u deploy:{in_a_command} https://staging.example.com/health"}},"tool_use_id":"toolu_01"}}"#
            ),
            format!(
                r#"{{"session_id":"abc123","cwd":"/repo","hook_event_name":"PostToolUse","tool_name":"Read","tool_response":{{"file":{{"filePath":"/repo/.env","content":"DATABASE_URL=postgres://app:{in_a_file}@db.internal:5432/app"}}}},"tool_use_id":"toolu_02"}}"#
            ),
            SESSION[4].to_owned(),
        ];
        let events: Vec<&str> = events.iter().map(String::as_str).collect();
        record(&scratch, &events);

        let details = kept_details(&scratch.home());
        let kept: String = details.iter().map(|record| record.text.as_str()).collect();
        for secret in secrets {
            assert!(
                kept.contains(secret.as_str()),
                "a redaction rule now removes {secret}, so it no longer tests the pack"
            );
        }

        let request = request(&scratch, "pack.jsonl");
        export(&request).unwrap();
        let pack = fs::read_to_string(&request.out).unwrap();
        for secret in secrets {
            assert!(!pack.contains(secret.as_str()));
        }
        for record in &details {
            assert!(!pack.contains(&record.key));
        }
        let rows: Vec<Value> = records(&request.out)
            .into_iter()
            .filter(|record| record["record"] == "chain_row")
            .map(|record| serde_json::from_str(record["canonical"].as_str().unwrap()).unwrap())
            .collect();
        assert_eq!(rows.len(), 5);
        for field in ["content", "input", "output"] {
            for row in &rows {
                let content = &row["data"][field];
                assert!(content.get("text").is_none());
                assert!(content.is_null() || content["hmac_sha256"].is_string());
            }
        }
    }

    #[test]
    fn a_log_that_holds_text_from_an_older_version_is_not_exported() {
        let scratch = TestDir::new();
        let home = scratch.home();
        home.prepare().unwrap();
        FileKeyStore::new(home.keys_dir())
            .generate(SigAlg::Ed25519)
            .unwrap();
        let older = r#"{"v":1,"kind":"prompt","ts":"2026-12-19T14:00:05.123Z","agent":"claude-code","session":"s-1","user":"dev","host":"mac","cwd":"/repo","data":{"content":{"mode":"redacted","text":"the old password","bytes":16,"redactions":0}}}"#;
        let (row, _) = append(None, older.to_owned(), &AwsLcSha256).unwrap();
        let mut line = serde_json::to_string(&row).unwrap();
        line.push('\n');
        let segment = home.log_dir().join("segment-0000000000000000001.jsonl");
        fs::write(&segment, line).unwrap();
        fs::set_permissions(&segment, Permissions::from_mode(0o600)).unwrap();

        let request = request(&scratch, "pack.jsonl");
        let refused = export(&request);
        assert!(matches!(
            refused,
            Err(CliError::Export(ExportError::OlderRows { count: 1, .. }))
        ));
        assert!(!request.out.exists());
        assert!(!scratch.path().join("pack.jsonl.scrutari-tmp").exists());
    }

    #[test]
    fn rows_that_were_not_signed_yet_are_signed_by_the_export() {
        let scratch = TestDir::new();
        record(&scratch, &SESSION[..3]);
        let request = request(&scratch, "pack.jsonl");
        export(&request).unwrap();
        let pack = records(&request.out);
        assert_eq!(
            kinds(&pack)
                .iter()
                .filter(|kind| **kind == "chain_anchor")
                .count(),
            2
        );
        let manifest = pack.last().unwrap();
        assert_eq!(manifest["counts"]["rows"], 3);
        assert_eq!(manifest["unanchored_tail"], 0);
        assert_eq!(pack[pack.len() - 2]["to_seq"], 3);
    }

    #[test]
    fn an_existing_file_is_never_overwritten() {
        let scratch = TestDir::new();
        record(&scratch, &SESSION);
        let request = request(&scratch, "pack.jsonl");
        fs::write(&request.out, "keep me").unwrap();
        let refused = export(&request);
        assert!(matches!(
            refused,
            Err(CliError::Export(ExportError::Exists(_)))
        ));
        assert_eq!(fs::read_to_string(&request.out).unwrap(), "keep me");
    }

    #[test]
    fn an_empty_log_gives_no_pack() {
        let scratch = TestDir::new();
        let request = request(&scratch, "pack.jsonl");
        assert!(matches!(
            export(&request),
            Err(CliError::Export(ExportError::Empty))
        ));
        scratch.home().prepare().unwrap();
        assert!(matches!(
            export(&request),
            Err(CliError::Export(ExportError::Empty))
        ));
        assert!(!request.out.exists());
        assert!(!scratch.path().join("pack.jsonl.scrutari-tmp").exists());
    }
}
