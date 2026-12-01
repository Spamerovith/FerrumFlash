//! Проверка одного файла. Каждый байт читается один раз и сразу идёт в SHA-256.

use crate::hashdb::{Hash, HashDb};
use crate::heur::{classify, evaluate, Kind, THRESHOLD};
use crate::trust;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const FIRST: usize = 64 * 1024;
// Буферы всех потоков должны помещаться в кеш процессора. 256 КБ выбрано по замерам.
const CHUNK: usize = 256 * 1024;
/// Сколько байт начала файла видит эвристика.
const HEAD: usize = 8 * 1024 * 1024;
/// Файлы крупнее не хешируются целиком: один такой файл надолго занял бы поток.
pub const HASH_LIMIT: u64 = 1024 * 1024 * 1024;
/// Доверенная подпись снижает оценку эвристики, но не отменяет её полностью.
const TRUST_DISCOUNT: u32 = 40;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Целиком проверяются только типы файлов, способные нести угрозу.
    Smart,
    /// Каждый файл проверяется целиком, до HASH_LIMIT.
    Full,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Точное совпадение SHA-256 с публичной базой.
    Malicious,
    /// Сработала эвристика либо хеш из базы имеет доверенную подпись.
    Suspicious,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Detection {
    pub path: PathBuf,
    pub sha256: String,
    pub size: u64,
    pub severity: Severity,
    pub score: u32,
    pub name: String,
    pub source: String,
    pub reasons: Vec<String>,
}

#[derive(Default)]
pub struct Outcome {
    pub detection: Option<Detection>,
    /// Файл слишком большой, проверено только начало.
    pub partial: bool,
}

pub struct Engine {
    pub db: Arc<HashDb>,
    /// Файлы, которые пользователь сам признал безопасными.
    pub allow: HashSet<Hash>,
}

/// Буферы потока. Выделяются один раз и переиспользуются для всех файлов.
pub struct Scratch {
    head: Vec<u8>,
    chunk: Vec<u8>,
}

impl Default for Scratch {
    fn default() -> Self {
        Self { head: vec![0; HEAD], chunk: vec![0; CHUNK] }
    }
}

impl Engine {
    /// `on_bytes` получает размер каждой прочитанной порции и возвращает `false`, чтобы прервать проверку.
    pub fn scan_file(
        &self,
        path: &Path,
        size: u64,
        mode: Mode,
        scratch: &mut Scratch,
        on_bytes: &mut dyn FnMut(u64) -> bool,
    ) -> io::Result<Outcome> {
        let mut file = open_sequential(path)?;
        self.scan_reader(&mut file, path, size, mode, scratch, on_bytes)
    }

    pub fn scan_reader(
        &self,
        r: &mut dyn Read,
        path: &Path,
        size: u64,
        mode: Mode,
        scratch: &mut Scratch,
        on_bytes: &mut dyn FnMut(u64) -> bool,
    ) -> io::Result<Outcome> {
        let Scratch { head, chunk } = scratch;
        let mut len = read_full(r, &mut head[..FIRST])?;
        if len == 0 || !on_bytes(len as u64) {
            return Ok(Outcome::default());
        }
        let kind = classify(path, &head[..len]);
        if mode == Mode::Smart && kind == Kind::Other {
            return Ok(Outcome::default());
        }

        let partial = size > HASH_LIMIT;
        let mut hasher = Sha256::new();
        hasher.update(&head[..len]);
        let mut eof = len < FIRST;

        if matches!(kind, Kind::Pe | Kind::Script) {
            while !eof && len < HEAD {
                let end = (len + CHUNK).min(HEAD);
                let n = read_full(r, &mut head[len..end])?;
                eof = n < end - len;
                hasher.update(&head[len..len + n]);
                len += n;
                if !on_bytes(n as u64) {
                    return Ok(Outcome::default());
                }
            }
        }
        // Файл может расти во время чтения, поэтому предел считается по прочитанным байтам.
        let mut total = len as u64;
        while !partial && !eof && total <= HASH_LIMIT {
            let n = read_full(r, chunk)?;
            eof = n < CHUNK;
            hasher.update(&chunk[..n]);
            total += n as u64;
            if !on_bytes(n as u64) {
                return Ok(Outcome::default());
            }
        }

        if !eof {
            // Полного хеша нет, а без него нельзя ни сверить базу, ни безопасно поместить файл в карантин.
            return Ok(Outcome { detection: None, partial: true });
        }
        let hash: Hash = hasher.finalize().into();
        let detection = self.judge(path, total, kind, &head[..len], hash);
        Ok(Outcome { detection, partial: false })
    }

    fn judge(&self, path: &Path, size: u64, kind: Kind, head: &[u8], hash: Hash) -> Option<Detection> {
        let make = |severity, score, name, source, reasons| Detection {
            path: path.to_path_buf(),
            sha256: hex::encode(hash),
            size,
            severity,
            score,
            name,
            source,
            reasons,
        };
        if let Some(hit) = self.db.lookup(&hash) {
            if self.allow.contains(&hash) {
                return None;
            }
            let name = hit.label.unwrap_or_else(|| "Известный вредоносный файл".into());
            let mut reasons = vec![format!("SHA-256 совпал с базой {}", hit.source)];
            // В агрегированные базы иногда попадают обычные подписанные программы.
            if kind == Kind::Pe && trust::is_trusted(path) {
                reasons.push("У файла действительная цифровая подпись. Возможно, это ошибка в базе".into());
                return Some(make(Severity::Suspicious, 80, name, hit.source, reasons));
            }
            return Some(make(Severity::Malicious, 100, name, hit.source, reasons));
        }

        let mut v = evaluate(kind, path, head);
        if v.score < THRESHOLD || self.allow.contains(&hash) {
            return None;
        }
        if kind == Kind::Pe && trust::is_trusted(path) {
            v.score -= TRUST_DISCOUNT;
            if v.score < THRESHOLD {
                return None;
            }
        }
        let name = if kind == Kind::Pe {
            "Подозрительная программа"
        } else {
            "Подозрительный скрипт"
        };
        Some(make(Severity::Suspicious, v.score.min(99), name.into(), "Эвристика FerrumFlash".into(), v.reasons))
    }
}

/// Читает до заполнения буфера. Меньший результат означает конец файла.
fn read_full(r: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

#[cfg(windows)]
fn open_sequential(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_SEQUENTIAL_SCAN;
    // Стандартный режим доступа (чтение, запись, удаление) не мешает другим программам.
    std::fs::OpenOptions::new().read(true).custom_flags(FILE_FLAG_SEQUENTIAL_SCAN).open(path)
}

#[cfg(not(windows))]
fn open_sequential(path: &Path) -> io::Result<File> {
    File::open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hashdb::Entry;

    fn engine(known: &[&[u8]]) -> Engine {
        let entries = known.iter().map(|d| Entry { hash: Sha256::digest(d).into(), label: None }).collect();
        Engine { db: HashDb::build(vec![("test".into(), entries)]).into(), allow: HashSet::new() }
    }

    fn scan(e: &Engine, name: &str, data: &[u8], mode: Mode) -> (Outcome, u64) {
        let mut read = 0;
        let out = e
            .scan_reader(&mut &data[..], Path::new(name), data.len() as u64, mode, &mut Scratch::default(), &mut |n| {
                read += n;
                true
            })
            .unwrap();
        (out, read)
    }

    /// Строка EICAR собирается из частей, чтобы антивирус не удалил исходник.
    fn eicar() -> Vec<u8> {
        [r"X5O!P%@AP[4\PZX54(P^)7CC)7}$", "EICAR-STANDARD-", "ANTIVIRUS-TEST-", "FILE!$H+H*"].concat().into_bytes()
    }

    #[test]
    fn detects_eicar() {
        let (out, _) = scan(&engine(&[]), "eicar.com", &eicar(), Mode::Full);
        assert_eq!(out.detection.unwrap().severity, Severity::Malicious);
    }

    #[test]
    fn hash_is_correct_at_every_buffer_boundary() {
        for size in [1, FIRST - 1, FIRST, FIRST + 1, CHUNK, FIRST + CHUNK, HEAD - 1, HEAD, HEAD + 1, HEAD + CHUNK] {
            for name in ["a.bin", "a.ps1"] {
                let data: Vec<u8> = (0..size).map(|i| (i * 31 % 251) as u8 + 1).collect();
                let (out, read) = scan(&engine(&[&data]), name, &data, Mode::Full);
                assert!(out.detection.is_some(), "{name} {size}");
                assert_eq!(read, size as u64);
            }
        }
    }

    #[test]
    fn smart_mode_reads_only_the_start_of_harmless_types() {
        let data = vec![1u8; 5 * CHUNK];
        let (_, read) = scan(&engine(&[]), "video.mkv", &data, Mode::Smart);
        assert_eq!(read, FIRST as u64);
        let (_, read) = scan(&engine(&[]), "archive.zip", &data, Mode::Smart);
        assert_eq!(read, data.len() as u64);
    }

    #[test]
    fn scratch_does_not_leak_between_files() {
        let e = engine(&[]);
        let mut s = Scratch::default();
        let bad = b"start -w hidden; iex (x).downloadstring('y')";
        let mut run = |data: &[u8]| {
            e.scan_reader(&mut &data[..], Path::new("a.ps1"), data.len() as u64, Mode::Full, &mut s, &mut |_| true)
                .unwrap()
                .detection
        };
        assert!(run(bad).is_some());
        assert!(run(b"echo 1").is_none());
    }

    #[test]
    fn allowlist_and_cancel() {
        let mut e = engine(&[b"evil"]);
        e.allow.insert(Sha256::digest(b"evil").into());
        assert!(scan(&e, "a.bin", b"evil", Mode::Full).0.detection.is_none());

        let data = vec![1u8; 4 * CHUNK];
        let mut calls = 0;
        e.scan_reader(
            &mut &data[..],
            Path::new("a"),
            data.len() as u64,
            Mode::Full,
            &mut Scratch::default(),
            &mut |_| {
                calls += 1;
                calls < 2
            },
        )
        .unwrap();
        assert_eq!(calls, 2);
    }
}
