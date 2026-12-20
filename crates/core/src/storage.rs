use std::fs;
use std::path::PathBuf;

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};

use crate::error::{DspError, Result};
use crate::models::AppConfig;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedSdrEnvelope {
    pub appid: u32,
    pub fetched_at_unix: i64,
    pub raw_json: String,
}

fn project_dirs() -> Result<ProjectDirs> {
    ProjectDirs::from("io", "deadlock-server-picker", "deadlock-server-picker")
        .ok_or(DspError::NoProjectDirs)
}

pub fn sdr_cache_path(appid: u32) -> Result<PathBuf> {
    let dirs = project_dirs()?;
    Ok(dirs.cache_dir().join(format!("sdr_{appid}.json")))
}

pub fn config_path() -> Result<PathBuf> {
    let dirs = project_dirs()?;
    Ok(dirs.config_dir().join("config.json"))
}

pub fn save_sdr_cache(appid: u32, fetched_at_unix: i64, raw_json: &str) -> Result<()> {
    let path = sdr_cache_path(appid)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let envelope = CachedSdrEnvelope {
        appid,
        fetched_at_unix,
        raw_json: raw_json.to_string(),
    };
    let serialized = serde_json::to_string(&envelope)?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, serialized)?;
    fs::rename(&tmp, &path)?;
    Ok(())
}

pub fn load_sdr_cache(appid: u32) -> Result<Option<CachedSdrEnvelope>> {
    let path = sdr_cache_path(appid)?;
    if !path.exists() {
        return Ok(None);
    }
    let content = fs::read_to_string(&path)?;
    let envelope: CachedSdrEnvelope = serde_json::from_str(&content)?;
    Ok(Some(envelope))
}

pub fn load_config() -> Result<AppConfig> {
    let path = config_path()?;
    if !path.exists() {
        return Ok(AppConfig::default());
    }
    let content = fs::read_to_string(&path)?;
    let cfg: AppConfig = serde_json::from_str(&content)?;
    Ok(cfg)
}

pub fn save_config(cfg: &AppConfig) -> Result<()> {
    let path = config_path()?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let serialized = serde_json::to_string_pretty(cfg)?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, serialized)?;
    fs::rename(&tmp, &path)?;
    Ok(())
}
