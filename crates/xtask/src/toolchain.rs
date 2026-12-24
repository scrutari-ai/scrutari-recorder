use serde::Deserialize;

use crate::error::GateError;
use crate::registry::Client;
use crate::workspace::{Workspace, read_toml};

const TOOLCHAIN_FILE: &str = "rust-toolchain.toml";

#[derive(Debug, Deserialize)]
struct ToolchainFile {
    toolchain: ToolchainSection,
}

#[derive(Debug, Deserialize)]
struct ToolchainSection {
    channel: String,
}

#[derive(Debug, Deserialize)]
struct Channel {
    pkg: ChannelPackages,
}

#[derive(Debug, Deserialize)]
struct ChannelPackages {
    rust: ChannelRust,
}

#[derive(Debug, Deserialize)]
struct ChannelRust {
    version: String,
}

pub(crate) fn run(workspace: &Workspace) -> Result<Vec<String>, GateError> {
    let toolchain_path = workspace.root.join(TOOLCHAIN_FILE);
    let pinned: ToolchainFile = read_toml(&toolchain_path)?;
    let channel_url = &workspace.rules.registry.stable_channel_url;
    let channel_text = Client::new().fetch_text(channel_url)?;
    let channel: Channel = toml::from_str(&channel_text)
        .map_err(|source| GateError::toml(channel_url.as_str(), source))?;
    let stable = stable_version(&channel.pkg.rust.version);
    if pinned.toolchain.channel == stable {
        return Ok(Vec::new());
    }
    Ok(vec![format!(
        "{TOOLCHAIN_FILE}: channel is {} but stable is {stable}",
        pinned.toolchain.channel
    )])
}

fn stable_version(channel_version: &str) -> &str {
    channel_version
        .split_whitespace()
        .next()
        .unwrap_or(channel_version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_version_drops_commit_and_date() {
        assert_eq!(stable_version("1.99.1 (58cf8f9c3 2026-10-13)"), "1.99.1");
        assert_eq!(stable_version("1.99.1"), "1.99.1");
    }
}
