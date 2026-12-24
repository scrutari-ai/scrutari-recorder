//! Deliberate holds below the latest release. Each hold states why it exists and the
//! condition the gate re-checks on every run; the day the condition stops holding, the
//! gate fails until the hold is removed or moved to the newest release that still needs it.

use std::collections::BTreeMap;

use semver::{Version, VersionReq};
use serde::Deserialize;

use crate::error::GateError;
use crate::registry::Release;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Hold {
    #[serde(rename = "crate")]
    pub crate_name: String,
    pub version: String,
    pub reason: String,
    pub until: Until,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) enum Until {
    /// A prerelease pin, allowed while the latest stable release does not accept the
    /// pinned version of `dependency`.
    StableAccepts { dependency: String },
    /// A pin below latest, allowed while the latest release and the pinned `partner`
    /// need versions of `shared` that no published release satisfies together.
    SharedWith { shared: String, partner: String },
}

pub(crate) type ReleaseSource<'a> = dyn FnMut(&str) -> Result<Vec<Release>, GateError> + 'a;

/// Findings for one hold. `pins` maps every crate pinned in a checked manifest to the
/// version pinned there.
pub(crate) fn check(
    hold: &Hold,
    pins: &BTreeMap<String, Version>,
    releases: &mut ReleaseSource<'_>,
) -> Result<Vec<String>, GateError> {
    let name = &hold.crate_name;
    let mut findings = Vec::new();
    if hold.reason.trim().is_empty() {
        findings.push(format!("hold on {name}: give the reason"));
    }
    let Ok(held_version) = Version::parse(&hold.version) else {
        findings.push(format!(
            "hold on {name}: `{}` is not a full version",
            hold.version
        ));
        return Ok(findings);
    };
    match pins.get(name) {
        None => findings.push(format!(
            "hold on {name}: no checked manifest pins it; remove the hold"
        )),
        Some(pinned) if *pinned != held_version => findings.push(format!(
            "hold on {name}: manifests pin {pinned} but the hold says {held_version}"
        )),
        Some(_) => {}
    }
    let own = releases(name)?;
    let meets = match &hold.until {
        Until::StableAccepts { dependency } => {
            let Some(dependency_version) = pins.get(dependency) else {
                findings.push(format!("hold on {name}: {dependency} is not pinned"));
                return Ok(findings);
            };
            stable_accepts(&own, dependency, dependency_version)
        }
        Until::SharedWith { shared, partner } => {
            let Some(partner_requirement) =
                partner_requirement(pins, partner, shared, releases, &mut findings, name)?
            else {
                return Ok(findings);
            };
            let shared_versions: Vec<Version> = releases(shared)?
                .into_iter()
                .filter(|release| !release.yanked)
                .map(|release| release.version)
                .collect();
            shared_with(&own, shared, &partner_requirement, &shared_versions)
        }
    };
    findings.extend(verdict(name, &held_version, &own, &meets));
    Ok(findings)
}

fn partner_requirement(
    pins: &BTreeMap<String, Version>,
    partner: &str,
    shared: &str,
    releases: &mut ReleaseSource<'_>,
    findings: &mut Vec<String>,
    name: &str,
) -> Result<Option<VersionReq>, GateError> {
    let Some(partner_version) = pins.get(partner) else {
        findings.push(format!("hold on {name}: {partner} is not pinned"));
        return Ok(None);
    };
    let requirement = releases(partner)?
        .into_iter()
        .find(|release| release.version == *partner_version)
        .and_then(|release| release.requirement(shared).cloned());
    if requirement.is_none() {
        findings.push(format!(
            "hold on {name}: {partner} {partner_version} does not depend on {shared}; remove the hold"
        ));
    }
    Ok(requirement)
}

/// Versions of the held crate that satisfy a `stable-accepts` hold: any release, stable
/// or not, whose requirement on `dependency` accepts the pinned version.
fn stable_accepts(own: &[Release], dependency: &str, dependency_version: &Version) -> Vec<Version> {
    own.iter()
        .filter(|release| !release.yanked)
        .filter(|release| {
            release
                .requirement(dependency)
                .is_some_and(|requirement| requirement.matches(dependency_version))
        })
        .map(|release| release.version.clone())
        .collect()
}

/// Stable versions of the held crate whose requirement on `shared` can be met together
/// with the partner's.
fn shared_with(
    own: &[Release],
    shared: &str,
    partner_requirement: &VersionReq,
    shared_versions: &[Version],
) -> Vec<Version> {
    own.iter()
        .filter(|release| !release.yanked && release.version.pre.is_empty())
        .filter(|release| {
            release.requirement(shared).is_some_and(|requirement| {
                shared_versions.iter().any(|version| {
                    requirement.matches(version) && partner_requirement.matches(version)
                })
            })
        })
        .map(|release| release.version.clone())
        .collect()
}

fn verdict(name: &str, held: &Version, own: &[Release], meets: &[Version]) -> Vec<String> {
    let newest_stable = own
        .iter()
        .filter(|release| !release.yanked && release.version.pre.is_empty())
        .map(|release| &release.version)
        .max();
    if let Some(version) = newest_stable.filter(|latest| meets.contains(latest)) {
        return vec![format!(
            "hold on {name} is no longer needed: {version} meets the condition; pin it and remove the hold"
        )];
    }
    match meets.iter().max() {
        None => vec![format!(
            "hold on {name}: no release meets the condition, so {held} does not either"
        )],
        Some(newest) if newest != held => vec![format!(
            "hold on {name}: held at {held} but {newest} is the newest release that meets the condition"
        )],
        Some(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(version: &str, yanked: bool, requirements: &[(&str, &str)]) -> Release {
        Release {
            version: Version::parse(version).unwrap(),
            yanked,
            requirements: requirements
                .iter()
                .map(|(name, req)| ((*name).to_owned(), VersionReq::parse(req).unwrap()))
                .collect(),
        }
    }

    fn radio_releases() -> Vec<Release> {
        vec![
            release(
                "0.16.0",
                false,
                &[("esp-hal", "^1.0.0-rc.1"), ("bt-hci", "^0.6.0")],
            ),
            release(
                "0.18.0",
                false,
                &[("esp-hal", "~1.1.0-rc.0"), ("bt-hci", "^0.8.0")],
            ),
            release(
                "1.0.0-beta.1",
                false,
                &[("esp-hal", "~1.2.0"), ("bt-hci", "^0.9.0")],
            ),
            release(
                "1.0.0-beta.2",
                true,
                &[("esp-hal", "~1.2.0"), ("bt-hci", "^0.9.0")],
            ),
        ]
    }

    fn host_releases() -> Vec<Release> {
        vec![
            release("0.7.0", false, &[("bt-hci", "^0.9.0")]),
            release("0.8.0", false, &[("bt-hci", "^0.10.0")]),
        ]
    }

    fn hci_releases() -> Vec<Release> {
        vec![release("0.9.0", false, &[]), release("0.10.1", false, &[])]
    }

    fn pins(entries: &[(&str, &str)]) -> BTreeMap<String, Version> {
        entries
            .iter()
            .map(|(name, version)| ((*name).to_owned(), Version::parse(version).unwrap()))
            .collect()
    }

    fn run(
        hold: &Hold,
        pins: &BTreeMap<String, Version>,
        radio: &[Release],
        host: &[Release],
    ) -> Vec<String> {
        let mut source = |name: &str| -> Result<Vec<Release>, GateError> {
            Ok(match name {
                "esp-radio" => radio.to_vec(),
                "trouble-host" => host.to_vec(),
                "bt-hci" => hci_releases(),
                _ => Vec::new(),
            })
        };
        check(hold, pins, &mut source).unwrap()
    }

    fn radio_hold() -> Hold {
        Hold {
            crate_name: "esp-radio".into(),
            version: "1.0.0-beta.1".into(),
            reason: "only release for esp-hal 1.2".into(),
            until: Until::StableAccepts {
                dependency: "esp-hal".into(),
            },
        }
    }

    fn host_hold() -> Hold {
        Hold {
            crate_name: "trouble-host".into(),
            version: "0.7.0".into(),
            reason: "bt-hci 0.9 to match esp-radio".into(),
            until: Until::SharedWith {
                shared: "bt-hci".into(),
                partner: "esp-radio".into(),
            },
        }
    }

    fn today() -> BTreeMap<String, Version> {
        pins(&[
            ("esp-hal", "1.2.2"),
            ("esp-radio", "1.0.0-beta.1"),
            ("trouble-host", "0.7.0"),
        ])
    }

    #[test]
    fn todays_holds_pass() {
        let pins = today();
        assert_eq!(
            run(&radio_hold(), &pins, &radio_releases(), &host_releases()),
            Vec::<String>::new()
        );
        assert_eq!(
            run(&host_hold(), &pins, &radio_releases(), &host_releases()),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_stable_radio_for_the_hal_ends_the_prerelease_hold() {
        let mut radio = radio_releases();
        radio.push(release(
            "1.0.0",
            false,
            &[("esp-hal", "~1.2.0"), ("bt-hci", "^0.10.0")],
        ));
        let findings = run(&radio_hold(), &today(), &radio, &host_releases());
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0].contains("no longer needed: 1.0.0"),
            "{findings:?}"
        );
    }

    #[test]
    fn a_newer_prerelease_must_be_taken() {
        let mut radio = radio_releases();
        radio.push(release("1.0.0-beta.3", false, &[("esp-hal", "~1.2.0")]));
        let findings = run(&radio_hold(), &today(), &radio, &host_releases());
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0].contains("1.0.0-beta.3 is the newest"),
            "{findings:?}"
        );
    }

    #[test]
    fn the_host_hold_ends_when_the_latest_host_matches_the_radio() {
        let mut host = host_releases();
        host.push(release("0.8.1", false, &[("bt-hci", "^0.9.0")]));
        let findings = run(&host_hold(), &today(), &radio_releases(), &host);
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0].contains("no longer needed: 0.8.1"),
            "{findings:?}"
        );
    }

    #[test]
    fn a_newer_matching_host_must_be_taken() {
        let mut host = host_releases();
        host.push(release("0.7.2", false, &[("bt-hci", "^0.9.0")]));
        let findings = run(&host_hold(), &today(), &radio_releases(), &host);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].contains("0.7.2 is the newest"), "{findings:?}");
    }

    #[test]
    fn holds_must_match_the_manifest_and_give_a_reason() {
        let mut hold = host_hold();
        hold.reason = " ".into();
        let pins = pins(&[
            ("esp-hal", "1.2.2"),
            ("esp-radio", "1.0.0-beta.1"),
            ("trouble-host", "0.6.0"),
        ]);
        let findings = run(&hold, &pins, &radio_releases(), &host_releases());
        assert_eq!(findings.len(), 2, "{findings:?}");
        let unpinned = run(
            &host_hold(),
            &BTreeMap::new(),
            &radio_releases(),
            &host_releases(),
        );
        assert!(
            unpinned[0].contains("no checked manifest pins it"),
            "{unpinned:?}"
        );
    }

    #[test]
    fn holds_parse_from_gate_rules() {
        let text = r#"
            crate = "trouble-host"
            version = "0.7.0"
            reason = "bt-hci 0.9"
            until = { kind = "shared-with", shared = "bt-hci", partner = "esp-radio" }
        "#;
        let hold: Hold = toml::from_str(text).unwrap();
        assert_eq!(hold.crate_name, "trouble-host");
        assert!(matches!(hold.until, Until::SharedWith { .. }));
        let unknown = text.replace("reason", "why");
        assert!(toml::from_str::<Hold>(&unknown).is_err());
    }
}
