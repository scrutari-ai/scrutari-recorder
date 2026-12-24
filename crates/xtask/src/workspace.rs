use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::GateError;
use crate::holds::Hold;

const RULES_FILE: &str = "gate-rules.toml";
const SKIPPED_DIRS: &[&str] = &["target", ".git", "node_modules"];

#[derive(Debug, Deserialize)]
pub(crate) struct GateRules {
    pub file_lengths: FileLengthRules,
    pub forbidden: ForbiddenRules,
    pub registry: RegistryRules,
    #[serde(default)]
    pub boundaries: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct FileLengthRules {
    pub max_lines: usize,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ForbiddenRules {
    pub rust: Vec<String>,
    pub markdown: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RegistryRules {
    pub index_url: String,
    pub stable_channel_url: String,
    #[serde(default)]
    pub extra_manifests: Vec<String>,
    #[serde(default)]
    pub extra_workspaces: Vec<String>,
    #[serde(default)]
    pub holds: Vec<Hold>,
}

pub(crate) struct Workspace {
    pub root: PathBuf,
    pub rules: GateRules,
}

impl Workspace {
    pub(crate) fn locate() -> Result<Self, GateError> {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = manifest_dir
            .ancestors()
            .find(|dir| dir.join(RULES_FILE).is_file() && dir.join("Cargo.toml").is_file())
            .map(Path::to_path_buf)
            .ok_or_else(|| GateError::RootNotFound(manifest_dir.clone()))?;
        let rules = read_toml(&root.join(RULES_FILE))?;
        Ok(Self { root, rules })
    }

    pub(crate) fn root_manifest_path(&self) -> PathBuf {
        self.root.join("Cargo.toml")
    }

    pub(crate) fn source_files(&self, extension: &str) -> Result<Vec<PathBuf>, GateError> {
        let mut found = Vec::new();
        collect_files(&self.root, extension, &mut found)?;
        found.sort();
        Ok(found)
    }

    pub(crate) fn relative(&self, path: &Path) -> String {
        path.strip_prefix(&self.root)
            .unwrap_or(path)
            .display()
            .to_string()
    }
}

pub(crate) fn read_toml<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, GateError> {
    let text = fs::read_to_string(path).map_err(|source| GateError::io(path, source))?;
    toml::from_str(&text).map_err(|source| GateError::toml(path, source))
}

fn collect_files(dir: &Path, extension: &str, found: &mut Vec<PathBuf>) -> Result<(), GateError> {
    let entries = fs::read_dir(dir).map_err(|source| GateError::io(dir, source))?;
    for entry in entries {
        let entry = entry.map_err(|source| GateError::io(dir, source))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|source| GateError::io(&path, source))?;
        if file_type.is_dir() {
            if !is_skipped_dir(&path) {
                collect_files(&path, extension, found)?;
            }
        } else if file_type.is_file() && path.extension().is_some_and(|ext| ext == extension) {
            found.push(path);
        }
    }
    Ok(())
}

fn is_skipped_dir(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| SKIPPED_DIRS.contains(&name) || name.starts_with('.'))
}
