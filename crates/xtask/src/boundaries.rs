use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::process::Command;

use serde::Deserialize;

use crate::error::GateError;
use crate::workspace::Workspace;

#[derive(Debug, Deserialize)]
struct Metadata {
    packages: Vec<Package>,
    workspace_members: Vec<String>,
    resolve: Resolve,
}

#[derive(Debug, Deserialize)]
struct Package {
    id: String,
    name: String,
}

#[derive(Debug, Deserialize)]
struct Resolve {
    nodes: Vec<Node>,
}

#[derive(Debug, Deserialize)]
struct Node {
    id: String,
    deps: Vec<NodeDep>,
}

#[derive(Debug, Deserialize)]
struct NodeDep {
    pkg: String,
}

pub(crate) fn run(workspace: &Workspace) -> Result<Vec<String>, GateError> {
    let mut manifests = vec![workspace.root_manifest_path()];
    for extra in &workspace.rules.registry.extra_workspaces {
        manifests.push(workspace.root.join(extra));
    }
    let mut findings = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for manifest in &manifests {
        let metadata = load_metadata(workspace, manifest)?;
        findings.extend(check_graph(workspace, &metadata, &mut seen));
    }
    for crate_name in workspace.rules.boundaries.keys() {
        if !seen.contains(crate_name) {
            findings.push(format!(
                "{crate_name}: listed in [boundaries] but not in any checked workspace"
            ));
        }
    }
    Ok(findings)
}

fn check_graph(
    workspace: &Workspace,
    metadata: &Metadata,
    seen: &mut BTreeSet<String>,
) -> Vec<String> {
    let names: BTreeMap<&str, &str> = metadata
        .packages
        .iter()
        .map(|package| (package.id.as_str(), package.name.as_str()))
        .collect();
    let edges: BTreeMap<&str, Vec<&str>> = metadata
        .resolve
        .nodes
        .iter()
        .map(|node| {
            (
                node.id.as_str(),
                node.deps.iter().map(|dep| dep.pkg.as_str()).collect(),
            )
        })
        .collect();

    let members: BTreeSet<&str> = metadata
        .workspace_members
        .iter()
        .filter_map(|id| names.get(id.as_str()).copied())
        .collect();
    let mut findings = Vec::new();
    for (crate_name, forbidden) in &workspace.rules.boundaries {
        if !members.contains(crate_name.as_str()) {
            continue;
        }
        seen.insert(crate_name.clone());
        let Some(root_id) = names
            .iter()
            .find(|(_, name)| **name == crate_name.as_str())
            .map(|(id, _)| *id)
        else {
            continue;
        };
        let reachable = reachable_names(root_id, &edges, &names);
        for forbidden_name in forbidden {
            if reachable.contains(forbidden_name.as_str()) {
                findings.push(format!(
                    "{crate_name} depends on {forbidden_name}, which is forbidden"
                ));
            }
        }
    }
    findings
}

fn load_metadata(workspace: &Workspace, manifest: &Path) -> Result<Metadata, GateError> {
    let output = Command::new("cargo")
        .args([
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--manifest-path",
        ])
        .arg(manifest)
        .current_dir(&workspace.root)
        .output()
        .map_err(|source| GateError::io(workspace.root.join("cargo metadata"), source))?;
    if !output.status.success() {
        return Err(GateError::CargoMetadata(
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ));
    }
    serde_json::from_slice(&output.stdout).map_err(GateError::MetadataJson)
}

fn reachable_names<'a>(
    root_id: &'a str,
    edges: &BTreeMap<&'a str, Vec<&'a str>>,
    names: &BTreeMap<&'a str, &'a str>,
) -> BTreeSet<&'a str> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut queue: VecDeque<&str> = VecDeque::from([root_id]);
    while let Some(id) = queue.pop_front() {
        for dep in edges.get(id).into_iter().flatten() {
            if seen.insert(dep) {
                queue.push_back(dep);
            }
        }
    }
    seen.into_iter()
        .filter_map(|id| names.get(id).copied())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reachability_is_transitive() {
        let names: BTreeMap<&str, &str> = [("a#1", "a"), ("b#1", "b"), ("c#1", "c"), ("d#1", "d")]
            .into_iter()
            .collect();
        let edges: BTreeMap<&str, Vec<&str>> = [
            ("a#1", vec!["b#1"]),
            ("b#1", vec!["c#1"]),
            ("c#1", Vec::new()),
            ("d#1", vec!["a#1"]),
        ]
        .into_iter()
        .collect();
        let from_a = reachable_names("a#1", &edges, &names);
        assert_eq!(from_a, ["b", "c"].into_iter().collect());
        assert!(!from_a.contains("d"));
        assert!(reachable_names("c#1", &edges, &names).is_empty());
    }
}
