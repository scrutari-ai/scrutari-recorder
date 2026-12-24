use std::fs;
use std::io;
use std::path::Path;
use std::process::{Command, Stdio};

use semver::Version;

use crate::error::GateError;
use crate::workspace::Workspace;

const VECTORS_DIR: &str = "vectors";
const SOURCE_PACK: &str = "valid.jsonl";
const TRUSTED_KEYS: &str = "trusted-keys.json";
const VERIFIER: &str = "scrutari-verify";
const ROW_PREFIX: &str = r#"{"record":"chain_row""#;
const ANCHOR_PREFIX: &str = r#"{"record":"chain_anchor""#;
const SIGNATURE_FIELD: &str = r#""signature":""#;
const SEQUENCE_FIELD: &str = r#""chain_seq":"#;
const ROW_VERSION_AS_STORED: &str = r#"{\"v\":2,"#;
const ROW_VERSION_EDITED: &str = r#"{\"v\":3,"#;
const FIRST_VERIFIER_WITH_TRUSTED_KEYS: Version = Version::new(1, 6, 0);
const EXIT_PASS: i32 = 0;
const EXIT_FAIL: i32 = 1;

type Tamper = fn(&str) -> Option<String>;

struct Vector {
    file: &'static str,
    tamper: Option<Tamper>,
    verifies: bool,
}

const VECTORS: &[Vector] = &[
    Vector {
        file: SOURCE_PACK,
        tamper: None,
        verifies: true,
    },
    Vector {
        file: "valid-ed25519.jsonl",
        tamper: None,
        verifies: true,
    },
    Vector {
        file: "forged-key.jsonl",
        tamper: None,
        verifies: false,
    },
    Vector {
        file: "edited-row.jsonl",
        tamper: Some(edit_row),
        verifies: false,
    },
    Vector {
        file: "removed-row.jsonl",
        tamper: Some(remove_row),
        verifies: false,
    },
    Vector {
        file: "reordered-rows.jsonl",
        tamper: Some(reorder_rows),
        verifies: false,
    },
    Vector {
        file: "altered-signature.jsonl",
        tamper: Some(alter_signature),
        verifies: false,
    },
    Vector {
        file: "truncated.jsonl",
        tamper: Some(truncate),
        verifies: false,
    },
];

fn positions(lines: &[&str], prefix: &str) -> Vec<usize> {
    lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.starts_with(prefix))
        .map(|(index, _)| index)
        .collect()
}

fn rebuilt(lines: &[String]) -> String {
    let mut pack = lines.join("\n");
    pack.push('\n');
    pack
}

fn owned(pack: &str) -> Vec<String> {
    pack.lines().map(str::to_owned).collect()
}

fn second_and_third_rows(pack: &str) -> Option<(usize, usize)> {
    let lines: Vec<&str> = pack.lines().collect();
    let rows = positions(&lines, ROW_PREFIX);
    Some((*rows.get(1)?, *rows.get(2)?))
}

fn edit_row(pack: &str) -> Option<String> {
    let (second, _) = second_and_third_rows(pack)?;
    let mut lines = owned(pack);
    let line = lines.get_mut(second)?;
    if !line.contains(ROW_VERSION_AS_STORED) {
        return None;
    }
    *line = line.replacen(ROW_VERSION_AS_STORED, ROW_VERSION_EDITED, 1);
    Some(rebuilt(&lines))
}

fn remove_row(pack: &str) -> Option<String> {
    let (second, _) = second_and_third_rows(pack)?;
    let mut lines = owned(pack);
    lines.remove(second);
    Some(rebuilt(&lines))
}

fn sequence_number(line: &str) -> Option<&str> {
    let from = line
        .find(SEQUENCE_FIELD)?
        .checked_add(SEQUENCE_FIELD.len())?;
    let rest = line.get(from..)?;
    rest.get(..rest.find(',')?)
}

fn with_sequence_number(line: &str, number: &str) -> Option<String> {
    let current = sequence_number(line)?;
    Some(line.replacen(
        &format!("{SEQUENCE_FIELD}{current},"),
        &format!("{SEQUENCE_FIELD}{number},"),
        1,
    ))
}

fn reorder_rows(pack: &str) -> Option<String> {
    let (second, third) = second_and_third_rows(pack)?;
    let mut lines = owned(pack);
    let second_number = sequence_number(lines.get(second)?)?.to_owned();
    let third_number = sequence_number(lines.get(third)?)?.to_owned();
    let renumbered_second = with_sequence_number(lines.get(second)?, &third_number)?;
    let renumbered_third = with_sequence_number(lines.get(third)?, &second_number)?;
    *lines.get_mut(second)? = renumbered_second;
    *lines.get_mut(third)? = renumbered_third;
    Some(rebuilt(&lines))
}

fn alter_signature(pack: &str) -> Option<String> {
    let borrowed: Vec<&str> = pack.lines().collect();
    let anchor = *positions(&borrowed, ANCHOR_PREFIX).first()?;
    let mut lines = owned(pack);
    let line = lines.get_mut(anchor)?;
    let first_digit = line
        .find(SIGNATURE_FIELD)?
        .checked_add(SIGNATURE_FIELD.len())?;
    let replacement = if line.get(first_digit..)?.starts_with('0') {
        "1"
    } else {
        "0"
    };
    line.replace_range(first_digit..first_digit.checked_add(1)?, replacement);
    Some(rebuilt(&lines))
}

fn truncate(pack: &str) -> Option<String> {
    let mut lines = owned(pack);
    lines.pop()?;
    Some(rebuilt(&lines))
}

fn read(path: &Path) -> Result<String, GateError> {
    fs::read_to_string(path).map_err(|source| GateError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn derived(source: &str, vector: &Vector, tamper: Tamper) -> Result<String, GateError> {
    tamper(source).ok_or_else(|| {
        GateError::Vector(format!(
            "{} cannot be derived from {SOURCE_PACK}",
            vector.file
        ))
    })
}

pub(crate) fn write(workspace: &Workspace) -> Result<(), GateError> {
    let dir = workspace.root.join(VECTORS_DIR);
    let source = read(&dir.join(SOURCE_PACK))?;
    for vector in VECTORS {
        if let Some(tamper) = vector.tamper {
            let path = dir.join(vector.file);
            fs::write(&path, derived(&source, vector, tamper)?)
                .map_err(|source| GateError::Io { path, source })?;
            println!("wrote {VECTORS_DIR}/{}", vector.file);
        }
    }
    Ok(())
}

fn verifier_exit(dir: &Path, file: &str) -> io::Result<Option<i32>> {
    let status = Command::new(VERIFIER)
        .arg("--pack")
        .arg(dir.join(file))
        .arg("--trusted-keys")
        .arg(dir.join(TRUSTED_KEYS))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    Ok(status.code())
}

fn installed_verifier() -> io::Result<Option<Version>> {
    let output = Command::new(VERIFIER)
        .arg("--version")
        .stderr(Stdio::null())
        .output()?;
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(text
        .split_whitespace()
        .last()
        .and_then(|version| Version::parse(version).ok()))
}

fn verifier_problem() -> Option<String> {
    match installed_verifier() {
        Ok(Some(version)) if version >= FIRST_VERIFIER_WITH_TRUSTED_KEYS => None,
        Ok(Some(version)) => Some(format!(
            "{VERIFIER} {version} is the one on your PATH; this check needs {FIRST_VERIFIER_WITH_TRUSTED_KEYS} or later, the first release with --trusted-keys. Run `cargo install {VERIFIER} --locked --force`"
        )),
        Ok(None) => Some(format!(
            "`{VERIFIER} --version` did not print a version number"
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Some(format!("{VERIFIER} is not installed; run `make tools`"))
        }
        Err(error) => Some(format!("{VERIFIER} could not be run: {error}")),
    }
}

pub(crate) fn run(workspace: &Workspace) -> Result<Vec<String>, GateError> {
    if let Some(problem) = verifier_problem() {
        return Ok(vec![problem]);
    }
    let dir = workspace.root.join(VECTORS_DIR);
    let source = read(&dir.join(SOURCE_PACK))?;
    let mut findings = Vec::new();
    for vector in VECTORS {
        let name = format!("{VECTORS_DIR}/{}", vector.file);
        if let Some(tamper) = vector.tamper
            && read(&dir.join(vector.file))? != derived(&source, vector, tamper)?
        {
            findings.push(format!(
                "{name} is not what `xtask write-vectors` derives from {SOURCE_PACK}"
            ));
        }
        let wanted = if vector.verifies {
            EXIT_PASS
        } else {
            EXIT_FAIL
        };
        match verifier_exit(&dir, vector.file) {
            Ok(Some(code)) if code == wanted => {}
            Ok(code) => findings.push(format!(
                "{name}: {VERIFIER} exited with {code:?}, expected {wanted}"
            )),
            Err(error) => findings.push(format!("{name}: {VERIFIER} could not be run: {error}")),
        }
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::{alter_signature, edit_row, remove_row, reorder_rows, truncate};

    const PACK: &str = concat!(
        "{\"record\":\"header\"}\n",
        "{\"record\":\"chain_row\",\"chain_seq\":1,\"canonical\":\"{\\\"v\\\":2,\\\"kind\\\":\\\"a\\\"}\"}\n",
        "{\"record\":\"chain_anchor\",\"id\":1,\"signature\":\"0abc\"}\n",
        "{\"record\":\"chain_row\",\"chain_seq\":2,\"canonical\":\"{\\\"v\\\":2,\\\"kind\\\":\\\"b\\\"}\"}\n",
        "{\"record\":\"chain_row\",\"chain_seq\":3,\"canonical\":\"{\\\"v\\\":2,\\\"kind\\\":\\\"c\\\"}\"}\n",
        "{\"record\":\"manifest\"}\n",
    );

    fn lines(pack: &str) -> Vec<&str> {
        pack.lines().collect()
    }

    #[test]
    fn each_tamper_changes_one_thing() {
        let original = lines(PACK);
        let edited = edit_row(PACK).unwrap();
        assert_eq!(
            lines(&edited)[3],
            original[3].replace(r#"{\"v\":2,"#, r#"{\"v\":3,"#)
        );
        assert_eq!(lines(&edited)[1], original[1]);

        let removed = remove_row(PACK).unwrap();
        assert_eq!(
            lines(&removed),
            [
                original[0],
                original[1],
                original[2],
                original[4],
                original[5]
            ]
        );

        let reordered = reorder_rows(PACK).unwrap();
        assert_eq!(
            lines(&reordered)[3],
            original[3].replace(r#""chain_seq":2,"#, r#""chain_seq":3,"#)
        );
        assert_eq!(
            lines(&reordered)[4],
            original[4].replace(r#""chain_seq":3,"#, r#""chain_seq":2,"#)
        );

        let altered = alter_signature(PACK).unwrap();
        assert!(lines(&altered)[2].contains(r#""signature":"1abc""#));
        assert!(
            alter_signature(&altered)
                .unwrap()
                .contains(r#""signature":"0abc""#)
        );

        let truncated = truncate(PACK).unwrap();
        assert_eq!(lines(&truncated).last(), Some(&original[4]));
        for pack in [edited, removed, reordered, altered, truncated] {
            assert!(pack.ends_with('\n'));
        }
    }

    #[test]
    fn a_pack_that_is_too_short_cannot_be_tampered_with() {
        let short = "{\"record\":\"header\"}\n{\"record\":\"chain_row\"}\n";
        assert!(edit_row(short).is_none());
        assert!(remove_row(short).is_none());
        assert!(reorder_rows(short).is_none());
        assert!(alter_signature(short).is_none());
    }
}
