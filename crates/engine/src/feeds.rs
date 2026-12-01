//! Публичные базы: загрузка, проверка, кеш на диске.

use crate::hashdb::{parse_hash, Entry, HashDb};
use crate::paths::{data_dir, write_atomic};
use serde::Serialize;
use std::time::{Duration, UNIX_EPOCH};

const MAX_FEED: u64 = 96 * 1024 * 1024;

#[derive(Clone, Copy)]
enum Format {
    /// Один хеш в строке, после `;` может идти описание.
    Lines,
    /// CSV MalwareBazaar: sha256 во втором столбце, семейство в девятом.
    BazaarCsv,
}

pub struct Feed {
    pub id: &'static str,
    pub name: &'static str,
    url: &'static str,
    format: Format,
    pub needs_key: bool,
    /// Меньше записей означает битый ответ: оставляем прежнюю копию.
    min_entries: usize,
}

pub const FEEDS: &[Feed] = &[
    // С 21 октября 2026 года abuse.ch отдаёт выгрузки только с личным ключом в пути.
    Feed {
        id: "bazaar",
        name: "MalwareBazaar",
        url: "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv",
        format: Format::BazaarCsv,
        needs_key: true,
        min_entries: 1,
    },
    Feed {
        id: "signature-base",
        name: "signature-base",
        url: "https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/hash-iocs.txt",
        format: Format::Lines,
        needs_key: false,
        min_entries: 300,
    },
    Feed {
        id: "malicious-hash",
        name: "malicious-hash",
        url: "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt",
        format: Format::Lines,
        needs_key: false,
        min_entries: 5000,
    },
];

#[derive(Serialize, Clone, Debug)]
pub struct FeedStatus {
    pub id: String,
    pub name: String,
    pub needs_key: bool,
    pub entries: usize,
    /// Unix-время последней успешной загрузки.
    pub updated: Option<u64>,
}

fn cache_path(feed: &Feed) -> std::path::PathBuf {
    data_dir().join("db").join(format!("{}.txt", feed.id))
}

/// Собирает базу из кеша на диске. Сеть не нужна.
pub fn load() -> (HashDb, Vec<FeedStatus>) {
    let mut sets = Vec::new();
    let mut status = Vec::new();
    for feed in FEEDS {
        let path = cache_path(feed);
        let entries =
            std::fs::read(&path).map(|raw| parse(feed.format, &String::from_utf8_lossy(&raw))).unwrap_or_default();
        let modified = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
        let updated = modified.and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs());
        status.push(FeedStatus {
            id: feed.id.into(),
            name: feed.name.into(),
            needs_key: feed.needs_key,
            entries: entries.len(),
            updated: updated.filter(|_| !entries.is_empty()),
        });
        sets.push((feed.name.to_string(), entries));
    }
    (HashDb::build(sets), status)
}

/// Скачивает фиды. Ошибка одного источника не мешает остальным. Возвращает список ошибок.
pub fn download(bazaar_key: Option<&str>) -> Vec<String> {
    let tls = ureq::tls::TlsConfig::builder().provider(ureq::tls::TlsProvider::NativeTls).build();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(120)))
        .https_only(true)
        .user_agent("FerrumFlash")
        .tls_config(tls)
        .build()
        .into();
    let mut errors = Vec::new();
    for feed in FEEDS {
        let url = match (feed.needs_key, bazaar_key) {
            (true, None) => continue,
            (true, Some(k)) => feed.url.replace("{key}", k),
            _ => feed.url.to_string(),
        };
        if let Err(mut e) = fetch_one(&agent, feed, &url) {
            // В URL может быть ключ, он не должен попасть в текст ошибки.
            if let Some(k) = bazaar_key {
                e = e.replace(k, "***");
            }
            errors.push(format!("{}: {e}", feed.name));
        }
    }
    errors
}

fn fetch_one(agent: &ureq::Agent, feed: &Feed, url: &str) -> Result<(), String> {
    let mut res = agent.get(url).call().map_err(|e| match e {
        ureq::Error::StatusCode(401 | 403) if feed.needs_key => "ключ не принят".to_string(),
        ureq::Error::StatusCode(c) => format!("сервер ответил {c}"),
        e => format!("нет соединения ({e})"),
    })?;
    let body =
        res.body_mut().with_config().limit(MAX_FEED).read_to_vec().map_err(|e| format!("загрузка прервана ({e})"))?;
    let n = parse(feed.format, &String::from_utf8_lossy(&body)).len();
    if n < feed.min_entries {
        return Err(format!("получено записей: {n}, это слишком мало. Оставлена прежняя копия"));
    }
    write_atomic(&cache_path(feed), &body).map_err(|e| e.to_string())
}

fn parse(format: Format, text: &str) -> Vec<Entry> {
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|line| match format {
            Format::Lines => {
                let (hash, rest) = line.split_once(';').unwrap_or((line, ""));
                let label = rest.split("http").next().unwrap_or("");
                let label = label.trim_matches(|c: char| c == '-' || c.is_whitespace());
                Some(Entry {
                    hash: parse_hash(hash.trim())?,
                    label: (!label.is_empty()).then(|| label.chars().take(80).collect()),
                })
            }
            Format::BazaarCsv => {
                let cols: Vec<&str> = line.split("\",").map(|c| c.trim().trim_matches('"')).collect();
                let label = cols.get(8).filter(|s| !s.is_empty() && **s != "n/a");
                Some(Entry { hash: parse_hash(cols.get(1)?)?, label: label.map(|s| s.to_string()) })
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lines_and_skips_weak_hashes() {
        let sha = "ab".repeat(32);
        let t = format!("# c\n\n0c2674c3a97c53082187d930efb645c2;md5\n{sha};Zxshell - http://x.y/z\n{sha}\r\n");
        let e = parse(Format::Lines, &t);
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].label.as_deref(), Some("Zxshell"));
        assert_eq!(e[1].label, None);
    }

    #[test]
    fn parses_bazaar_csv() {
        let sha = "cd".repeat(32);
        let t = format!(
            "# h\n\"2026-11-30 10:00:00\", \"{sha}\", \"m\", \"s\", \"rep\", \"a, b.exe\", \"exe\", \"mime\", \"AgentTesla\", \"x\"\n"
        );
        let e = parse(Format::BazaarCsv, &t);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].label.as_deref(), Some("AgentTesla"));
    }
}
