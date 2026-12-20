use thiserror::Error;

pub type Result<T> = std::result::Result<T, DspError>;

#[derive(Debug, Error)]
pub enum DspError {
    #[error("Network request failed: {0}")]
    Network(#[from] reqwest::Error),

    #[error("Failed to parse SDR config JSON: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Offline mode requested, but no cached SDR config exists for appid {appid} ({path})")]
    OfflineCacheMissing { appid: u32, path: String },

    #[error("Could not determine OS configuration/cache directories")]
    NoProjectDirs,

    #[error("Invalid PoP code '{0}': must be 1..=16 lowercase ASCII alphanumeric, '_', or '-' characters")]
    InvalidPopCode(String),

    #[error("Unknown PoP code(s): {0}")]
    UnknownPopCode(String),

    #[error("Administrator / root privileges are required to modify OS firewall rules: {0}")]
    ElevationRequired(String),

    #[error("Privilege elevation was cancelled by the user")]
    ElevationCancelled,

    #[error("No supported OS firewall backend is available: {0}")]
    BackendUnavailable(String),

    #[error("Firewall command failed: {0}")]
    FirewallCommand(String),

    #[error("Windows Firewall COM error: {0}")]
    WindowsCom(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
