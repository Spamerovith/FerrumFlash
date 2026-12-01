//! Настройки и список угроз на диске.

use ff_engine::hashdb::{parse_hash, Hash};
use ff_engine::paths::{data_dir, write_atomic};
use ff_engine::Detection;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};

#[derive(Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub watch: bool,
    /// Ключ abuse.ch, зашифрованный через DPAPI.
    pub bazaar_key: Option<String>,
    pub allow: BTreeSet<String>,
    pub last_scan: Option<u64>,
}

impl Default for Settings {
    fn default() -> Self {
        Self { watch: true, bazaar_key: None, allow: BTreeSet::new(), last_scan: None }
    }
}

impl Settings {
    pub fn allow_hashes(&self) -> HashSet<Hash> {
        self.allow.iter().filter_map(|s| parse_hash(s)).collect()
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Threat {
    pub id: String,
    #[serde(flatten)]
    pub detection: Detection,
}

fn load<T: DeserializeOwned>(name: &str) -> Option<T> {
    serde_json::from_slice(&std::fs::read(data_dir().join(name)).ok()?).ok()
}

fn save<T: Serialize>(name: &str, value: &T) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    write_atomic(&data_dir().join(name), &json).map_err(|e| format!("Не удалось сохранить данные: {e}"))
}

pub fn load_settings() -> Settings {
    load("settings.json").unwrap_or_default()
}

pub fn save_settings(s: &Settings) -> Result<(), String> {
    save("settings.json", s)
}

/// Файлы, удалённые между запусками, в список не попадают.
pub fn load_threats() -> Vec<Threat> {
    let mut t: Vec<Threat> = load("threats.json").unwrap_or_default();
    t.retain(|x| x.detection.path.exists());
    t
}

pub fn save_threats(t: &[Threat]) {
    let _ = save("threats.json", &t);
}
