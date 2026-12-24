use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use semver::Version;
use serde::Deserialize;
use toml::Value;

use crate::error::GateError;
use crate::holds;
use crate::registry::{Client, is_newer, parse_exact, parse_pinned};
use crate::workspace::{Workspace, read_toml};

const DEPENDENCY_TABLES: &[&str] = &["dependencies", "dev-dependencies", "build-dependencies"];

#[derive(Debug, Deserialize)]
struct RootManifest {
    workspace: WorkspaceSection,
}

#[derive(Debug, Deserialize)]
struct WorkspaceSection {
    #[serde(default)]
    members: Vec<String>,
    #[serde(default)]
    dependencies: BTreeMap<String, Value>,
}

#[derive(Debug, Deserialize)]
struct MemberManifest {
    package: MemberPackage,
    #[serde(flatten)]
    rest: BTreeMap<String, Value>,
}

#[derive(Debug, Deserialize)]
struct MemberPackage {
    name: String,
}

/// What one run of the check needs besides the dependency table at hand.
struct PinCheck<'a> {
    client: &'a Client,
    index_url: &'a str,
    held: BTreeSet<&'a str>,
    pins: BTreeMap<String, Version>,
    findings: Vec<String>,
}

pub(crate) fn run(workspace: &Workspace) -> Result<Vec<String>, GateError> {
    let root_manifest_path = workspace.root_manifest_path();
    let root: RootManifest = read_toml(&root_manifest_path)?;
    let client = Client::new();
    let registry = &workspace.rules.registry;
    let mut check = PinCheck {
        client: &client,
        index_url: &registry.index_url,
        held: registry
            .holds
            .iter()
            .map(|hold| hold.crate_name.as_str())
            .collect(),
        pins: BTreeMap::new(),
        findings: Vec::new(),
    };

    check_pins(&mut check, "workspace", &root.workspace.dependencies)?;

    for member in &root.workspace.members {
        let manifest_path = workspace.root.join(member).join("Cargo.toml");
        check.findings.extend(check_member(&manifest_path)?);
    }

    for extra in &workspace.rules.registry.extra_manifests {
        let manifest_path = workspace.root.join(extra);
        let manifest: MemberManifest = read_toml(&manifest_path)?;
        for table_name in DEPENDENCY_TABLES {
            let Some(Value::Table(dependencies)) = manifest.rest.get(*table_name) else {
                continue;
            };
            let pins: BTreeMap<String, Value> = dependencies
                .iter()
                .map(|(name, spec)| (name.clone(), spec.clone()))
                .collect();
            check_pins(&mut check, extra, &pins)?;
        }
    }

    for hold in &registry.holds {
        let mut source = |name: &str| client.releases(&registry.index_url, name);
        let found = holds::check(hold, &check.pins, &mut source)?;
        check.findings.extend(found);
    }
    Ok(check.findings)
}

/// Every pin must name a full version and be the latest stable release, except crates
/// under a hold in gate-rules.toml, which the hold check judges instead.
fn check_pins(
    check: &mut PinCheck<'_>,
    origin: &str,
    dependencies: &BTreeMap<String, Value>,
) -> Result<(), GateError> {
    for (crate_name, spec) in dependencies {
        let Some(requirement) = version_requirement(spec) else {
            continue;
        };
        let registry_name = spec
            .as_table()
            .and_then(|table| table.get("package"))
            .and_then(Value::as_str)
            .unwrap_or(crate_name);
        if check.held.contains(registry_name) {
            if let Some(version) = parse_exact(requirement) {
                check.pins.insert(registry_name.to_owned(), version);
            } else {
                check.findings.push(format!(
                    "{origin}: {crate_name} requirement `{requirement}` must name a full version"
                ));
            }
            continue;
        }
        let Some(pinned) = parse_pinned(requirement) else {
            check.findings.push(format!(
                "{origin}: {crate_name} requirement `{requirement}` must pin major.minor.patch"
            ));
            continue;
        };
        check.pins.insert(registry_name.to_owned(), pinned.clone());
        let latest = check.client.latest_stable(check.index_url, registry_name)?;
        if is_newer(&latest, &pinned) {
            check.findings.push(format!(
                "{origin}: {crate_name} pinned {pinned} but {latest} is available"
            ));
        }
    }
    Ok(())
}

fn version_requirement(spec: &Value) -> Option<&str> {
    match spec {
        Value::String(requirement) => Some(requirement.as_str()),
        Value::Table(table) if table.contains_key("path") => None,
        Value::Table(table) => table.get("version").and_then(Value::as_str),
        _ => None,
    }
}

fn check_member(manifest_path: &Path) -> Result<Vec<String>, GateError> {
    let manifest: MemberManifest = read_toml(manifest_path)?;
    let mut findings = Vec::new();
    for table_name in DEPENDENCY_TABLES {
        let Some(Value::Table(dependencies)) = manifest.rest.get(*table_name) else {
            continue;
        };
        for (dependency, spec) in dependencies {
            if !comes_from_workspace(spec) {
                findings.push(format!(
                    "{}: {table_name}.{dependency} must use `workspace = true` or `path`",
                    manifest.package.name
                ));
            }
        }
    }
    if let Some(Value::Table(targets)) = manifest.rest.get("target") {
        for (target, tables) in targets {
            let Value::Table(tables) = tables else {
                continue;
            };
            for table_name in DEPENDENCY_TABLES {
                let Some(Value::Table(dependencies)) = tables.get(*table_name) else {
                    continue;
                };
                for (dependency, spec) in dependencies {
                    if !comes_from_workspace(spec) {
                        findings.push(format!(
                            "{}: target.{target}.{table_name}.{dependency} must use `workspace = true` or `path`",
                            manifest.package.name
                        ));
                    }
                }
            }
        }
    }
    Ok(findings)
}

fn comes_from_workspace(spec: &Value) -> bool {
    match spec {
        Value::Table(table) => {
            table.get("workspace").and_then(Value::as_bool) == Some(true)
                || table.contains_key("path")
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_and_path_dependencies_are_accepted() {
        let workspace_dep: Value = toml::from_str("workspace = true").unwrap();
        let path_dep: Value = toml::from_str("path = \"../other\"").unwrap();
        let versioned: Value = toml::from_str("version = \"1.0.0\"").unwrap();
        assert!(comes_from_workspace(&workspace_dep));
        assert!(comes_from_workspace(&path_dep));
        assert!(!comes_from_workspace(&versioned));
        assert!(!comes_from_workspace(&Value::String("1.0.0".into())));
    }

    #[test]
    fn version_requirement_reads_strings_and_tables() {
        let plain = Value::String("1.2.3".into());
        let table: Value = toml::from_str("version = \"4.5.6\"\nfeatures = [\"a\"]").unwrap();
        let path_only: Value = toml::from_str("path = \"../x\"").unwrap();
        let path_with_version: Value =
            toml::from_str("path = \"../x\"\nversion = \"0.1.0\"").unwrap();
        assert_eq!(version_requirement(&plain), Some("1.2.3"));
        assert_eq!(version_requirement(&table), Some("4.5.6"));
        assert_eq!(version_requirement(&path_only), None);
        assert_eq!(version_requirement(&path_with_version), None);
    }
}
