use std::io::Read;

use semver::{Version, VersionReq};
use serde::Deserialize;
use ureq::Agent;
use ureq::tls::{RootCerts, TlsConfig};

use crate::error::GateError;

#[derive(Debug, Deserialize)]
struct IndexEntry {
    vers: String,
    yanked: bool,
    #[serde(default)]
    deps: Vec<IndexDependency>,
}

#[derive(Debug, Deserialize)]
struct IndexDependency {
    name: String,
    req: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    package: Option<String>,
}

/// One published version with its normal dependency requirements, by registry name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Release {
    pub version: Version,
    pub yanked: bool,
    pub requirements: Vec<(String, VersionReq)>,
}

impl Release {
    pub(crate) fn requirement(&self, dependency: &str) -> Option<&VersionReq> {
        self.requirements
            .iter()
            .find(|(name, _)| name == dependency)
            .map(|(_, requirement)| requirement)
    }
}

pub(crate) struct Client {
    agent: Agent,
}

impl Client {
    pub(crate) fn new() -> Self {
        let tls = TlsConfig::builder()
            .root_certs(RootCerts::PlatformVerifier)
            .build();
        let agent = Agent::config_builder()
            .tls_config(tls)
            .http_status_as_error(true)
            .build()
            .new_agent();
        Self { agent }
    }

    pub(crate) fn fetch_text(&self, url: &str) -> Result<String, GateError> {
        let mut response = self
            .agent
            .get(url)
            .call()
            .map_err(|source| GateError::http(url, source))?;
        let mut text = String::new();
        response
            .body_mut()
            .as_reader()
            .read_to_string(&mut text)
            .map_err(|source| GateError::http(url, ureq::Error::Io(source)))?;
        Ok(text)
    }

    pub(crate) fn latest_stable(
        &self,
        index_url: &str,
        crate_name: &str,
    ) -> Result<Version, GateError> {
        let url = format!("{index_url}/{}", index_path(crate_name));
        let body = self.fetch_text(&url)?;
        newest_stable_in(&body, crate_name)
    }

    pub(crate) fn releases(
        &self,
        index_url: &str,
        crate_name: &str,
    ) -> Result<Vec<Release>, GateError> {
        let url = format!("{index_url}/{}", index_path(crate_name));
        let body = self.fetch_text(&url)?;
        releases_in(&body, crate_name)
    }
}

/// Every parsable release in a sparse index file. Versions or requirements that do not
/// parse are skipped, as cargo itself would never select them.
pub(crate) fn releases_in(body: &str, crate_name: &str) -> Result<Vec<Release>, GateError> {
    let mut releases = Vec::new();
    for line in body.lines().filter(|line| !line.trim().is_empty()) {
        let entry: IndexEntry =
            serde_json::from_str(line).map_err(|source| GateError::IndexJson {
                crate_name: crate_name.to_owned(),
                source,
            })?;
        let Ok(version) = Version::parse(&entry.vers) else {
            continue;
        };
        let requirements = entry
            .deps
            .into_iter()
            .filter(|dependency| {
                dependency
                    .kind
                    .as_deref()
                    .is_none_or(|kind| kind == "normal")
            })
            .filter_map(|dependency| {
                let requirement = VersionReq::parse(&dependency.req).ok()?;
                Some((dependency.package.unwrap_or(dependency.name), requirement))
            })
            .collect();
        releases.push(Release {
            version,
            yanked: entry.yanked,
            requirements,
        });
    }
    Ok(releases)
}

pub(crate) fn index_path(crate_name: &str) -> String {
    let name = crate_name.to_ascii_lowercase();
    match name.len() {
        1 => format!("1/{name}"),
        2 => format!("2/{name}"),
        3 => format!("3/{}/{name}", name.get(..1).unwrap_or_default()),
        _ => format!(
            "{}/{}/{name}",
            name.get(..2).unwrap_or_default(),
            name.get(2..4).unwrap_or_default()
        ),
    }
}

fn newest_stable_in(body: &str, crate_name: &str) -> Result<Version, GateError> {
    let mut newest: Option<Version> = None;
    for line in body.lines().filter(|line| !line.trim().is_empty()) {
        let entry: IndexEntry =
            serde_json::from_str(line).map_err(|source| GateError::IndexJson {
                crate_name: crate_name.to_owned(),
                source,
            })?;
        if entry.yanked {
            continue;
        }
        let Ok(version) = Version::parse(&entry.vers) else {
            continue;
        };
        if !version.pre.is_empty() {
            continue;
        }
        if newest
            .as_ref()
            .is_none_or(|current| is_newer(&version, current))
        {
            newest = Some(version);
        }
    }
    newest.ok_or_else(|| GateError::NoStableRelease(crate_name.to_owned()))
}

pub(crate) fn is_newer(candidate: &Version, current: &Version) -> bool {
    (candidate.major, candidate.minor, candidate.patch)
        > (current.major, current.minor, current.patch)
}

/// A pin as written, prerelease included: `=1.0.0-beta.1` is `1.0.0-beta.1`.
pub(crate) fn parse_exact(requirement: &str) -> Option<Version> {
    Version::parse(requirement.trim().trim_start_matches(['^', '=', '~'])).ok()
}

pub(crate) fn parse_pinned(requirement: &str) -> Option<Version> {
    let trimmed = requirement.trim().trim_start_matches(['^', '=', '~']);
    let numeric = trimmed.split('+').next().unwrap_or(trimmed);
    let mut parts = numeric.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(Version::new(major, minor, patch))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_paths_follow_the_sparse_layout() {
        assert_eq!(index_path("a"), "1/a");
        assert_eq!(index_path("io"), "2/io");
        assert_eq!(index_path("syn"), "3/s/syn");
        assert_eq!(index_path("serde"), "se/rd/serde");
        assert_eq!(index_path("Cargo_Metadata"), "ca/rg/cargo_metadata");
    }

    #[test]
    fn pinned_versions_drop_operators_and_build_metadata() {
        assert_eq!(parse_pinned("^1.2.3"), Some(Version::new(1, 2, 3)));
        assert_eq!(parse_pinned("=0.9.1"), Some(Version::new(0, 9, 1)));
        assert_eq!(
            parse_pinned("1.1.8+spec-1.1.0"),
            Some(Version::new(1, 1, 8))
        );
        assert_eq!(parse_pinned("1.0"), None);
        assert_eq!(parse_pinned("1.2.3.4"), None);
    }

    #[test]
    fn newest_stable_skips_yanked_and_prereleases() {
        let body = concat!(
            "{\"vers\":\"1.0.0\",\"yanked\":false}\n",
            "{\"vers\":\"1.2.0\",\"yanked\":true}\n",
            "{\"vers\":\"2.0.0-rc.1\",\"yanked\":false}\n",
            "{\"vers\":\"1.1.3\",\"yanked\":false}\n",
            "\n"
        );
        assert_eq!(
            newest_stable_in(body, "demo").unwrap(),
            Version::new(1, 1, 3)
        );
    }

    #[test]
    fn newest_stable_fails_when_nothing_is_stable() {
        let body = "{\"vers\":\"0.1.0-beta\",\"yanked\":false}\n";
        assert!(matches!(
            newest_stable_in(body, "demo"),
            Err(GateError::NoStableRelease(name)) if name == "demo"
        ));
    }

    #[test]
    fn releases_keep_normal_requirements_under_their_registry_names() {
        let body = concat!(
            "{\"vers\":\"1.0.0-beta.1\",\"yanked\":false,\"deps\":[",
            "{\"name\":\"bt-hci\",\"req\":\"^0.9.0\",\"kind\":\"normal\"},",
            "{\"name\":\"hal\",\"package\":\"esp-hal\",\"req\":\"~1.2.0\",\"kind\":null},",
            "{\"name\":\"tester\",\"req\":\"^1\",\"kind\":\"dev\"}]}\n",
            "{\"vers\":\"not a version\",\"yanked\":false}\n"
        );
        let releases = releases_in(body, "demo").unwrap();
        assert_eq!(releases.len(), 1);
        let release = &releases[0];
        assert_eq!(release.version, Version::parse("1.0.0-beta.1").unwrap());
        assert!(release.requirement("bt-hci").is_some());
        assert!(
            release
                .requirement("esp-hal")
                .unwrap()
                .matches(&Version::new(1, 2, 2))
        );
        assert_eq!(release.requirement("tester"), None);
        assert_eq!(release.requirement("hal"), None);
    }

    #[test]
    fn exact_pins_keep_prereleases() {
        assert_eq!(
            parse_exact("=1.0.0-beta.1"),
            Some(Version::parse("1.0.0-beta.1").unwrap())
        );
        assert_eq!(parse_exact("~1.2.2"), Some(Version::new(1, 2, 2)));
        assert_eq!(parse_exact("1.2"), None);
    }

    #[test]
    fn newer_compares_release_numbers_only() {
        let current = Version::new(1, 4, 0);
        assert!(is_newer(&Version::new(1, 4, 1), &current));
        assert!(is_newer(&Version::new(2, 0, 0), &current));
        assert!(!is_newer(&Version::new(1, 3, 9), &current));
        assert!(!is_newer(&Version::new(1, 4, 0), &current));
    }
}
