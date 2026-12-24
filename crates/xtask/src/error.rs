use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub(crate) enum GateError {
    #[error(
        "usage: xtask <file-lengths|forbidden|boundaries|toolchain|outdated|vectors|all|write-vectors|plugin>"
    )]
    Usage,
    #[error("test vectors: {0}")]
    Vector(String),
    #[error("plugin: {0}")]
    Plugin(String),
    #[error("unknown check `{0}`")]
    UnknownCheck(String),
    #[error("workspace root not found from {0}")]
    RootNotFound(PathBuf),
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{path}: {source}")]
    Toml {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("request to {url} failed: {source}")]
    Http {
        url: String,
        #[source]
        source: Box<ureq::Error>,
    },
    #[error("index entry for {crate_name} is not valid JSON: {source}")]
    IndexJson {
        crate_name: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("no stable release of {0} found in the index")]
    NoStableRelease(String),
    #[error("cargo metadata failed: {0}")]
    CargoMetadata(String),
    #[error("cargo metadata output is not valid JSON: {0}")]
    MetadataJson(#[source] serde_json::Error),
    #[error("{count} gate finding(s)")]
    Findings { count: usize },
}

impl GateError {
    pub(crate) fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    pub(crate) fn toml(path: impl Into<PathBuf>, source: toml::de::Error) -> Self {
        Self::Toml {
            path: path.into(),
            source,
        }
    }

    pub(crate) fn http(url: impl Into<String>, source: ureq::Error) -> Self {
        Self::Http {
            url: url.into(),
            source: Box::new(source),
        }
    }
}
