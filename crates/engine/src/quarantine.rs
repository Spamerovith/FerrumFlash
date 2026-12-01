//! Карантин. Файл кодируется, чтобы его нельзя было запустить, и его всегда можно вернуть.

use crate::analyze::Detection;
use crate::paths::{data_dir, write_atomic};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const KEY: u8 = 0xA7;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Item {
    pub id: String,
    pub added: u64,
    #[serde(flatten)]
    pub detection: Detection,
}

pub struct Quarantine {
    dir: PathBuf,
}

impl Default for Quarantine {
    fn default() -> Self {
        Self { dir: data_dir().join("quarantine") }
    }
}

impl Quarantine {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn blob(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.ffq"))
    }
    fn meta(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    /// Переносит файл в карантин, только если его содержимое не изменилось с момента проверки.
    pub fn add(&self, d: &Detection) -> Result<Item, String> {
        fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let id = format!("{}-{}", d.sha256.get(..16).ok_or("Неверный хеш")?, now.as_nanos());
        let item = Item { id: id.clone(), added: now.as_secs(), detection: d.clone() };
        let blob = self.blob(&id);

        let result = (|| {
            let mut src = open_locked(&d.path).map_err(explain)?;
            let sha = transcode(&mut src, &blob, true).map_err(explain)?;
            if sha != d.sha256 {
                return Err("Файл изменился после проверки. Запустите проверку ещё раз".to_string());
            }
            let json = serde_json::to_vec_pretty(&item).map_err(|e| e.to_string())?;
            // Сначала сохраняем копию и описание, и только потом удаляем оригинал.
            write_atomic(&self.meta(&id), &json).map_err(|e| e.to_string())?;
            fs::remove_file(&d.path).map_err(explain)
        })();
        if let Err(e) = result {
            let _ = fs::remove_file(&blob);
            let _ = fs::remove_file(self.meta(&id));
            return Err(e);
        }
        Ok(item)
    }

    pub fn list(&self) -> Vec<Item> {
        let Ok(rd) = fs::read_dir(&self.dir) else { return Vec::new() };
        let mut items: Vec<Item> = rd
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
            .filter_map(|e| serde_json::from_slice(&fs::read(e.path()).ok()?).ok())
            .collect();
        items.sort_by(|a, b| b.added.cmp(&a.added).then_with(|| a.id.cmp(&b.id)));
        items
    }

    /// Идентификатор приходит из интерфейса. Ищем его в списке, а не подставляем в путь.
    fn find(&self, id: &str) -> Result<Item, String> {
        self.list().into_iter().find(|i| i.id == id).ok_or_else(|| "Файла уже нет в карантине".into())
    }

    /// Возвращает файл на прежнее место. Существующий файл не перезаписывается.
    pub fn restore(&self, id: &str) -> Result<Item, String> {
        let item = self.find(id)?;
        let target = &item.detection.path;
        if target.exists() {
            return Err("На прежнем месте уже есть файл с таким именем".into());
        }
        if let Some(dir) = target.parent() {
            fs::create_dir_all(dir).map_err(explain)?;
        }
        let mut src = File::open(self.blob(&item.id)).map_err(explain)?;
        let sha = transcode(&mut src, target, false).map_err(explain)?;
        if sha != item.detection.sha256 {
            let _ = fs::remove_file(target);
            return Err("Копия в карантине повреждена".into());
        }
        self.erase(&item)?;
        Ok(item)
    }

    pub fn delete(&self, id: &str) -> Result<(), String> {
        let item = self.find(id)?;
        self.erase(&item)
    }

    fn erase(&self, item: &Item) -> Result<(), String> {
        fs::remove_file(self.blob(&item.id)).map_err(explain)?;
        fs::remove_file(self.meta(&item.id)).map_err(explain)
    }
}

/// Пока идёт копирование, никто не может изменить файл.
#[cfg(windows)]
fn open_locked(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const SHARE_READ_DELETE: u32 = 0x1 | 0x4;
    fs::OpenOptions::new().read(true).share_mode(SHARE_READ_DELETE).open(path)
}
#[cfg(not(windows))]
fn open_locked(path: &Path) -> io::Result<File> {
    File::open(path)
}

/// Кодирует или декодирует поток в новый файл. Возвращает SHA-256 исходного содержимого.
fn transcode(src: &mut File, dst: &Path, encode: bool) -> io::Result<String> {
    let mut out = File::create_new(dst)?;
    let copied = (|| {
        let mut buf = vec![0u8; 1024 * 1024];
        let mut hasher = Sha256::new();
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if encode {
                hasher.update(&buf[..n]);
            }
            buf[..n].iter_mut().for_each(|b| *b ^= KEY);
            if !encode {
                hasher.update(&buf[..n]);
            }
            out.write_all(&buf[..n])?;
        }
        out.sync_all()?;
        Ok(hex::encode(hasher.finalize()))
    })();
    if copied.is_err() {
        drop(out);
        let _ = fs::remove_file(dst);
    }
    copied
}

fn explain(e: io::Error) -> String {
    match (e.kind(), e.raw_os_error()) {
        (io::ErrorKind::NotFound, _) => "Файла уже нет на диске".into(),
        (io::ErrorKind::PermissionDenied, _) => "Нет доступа к файлу. Запустите FerrumFlash от администратора".into(),
        (_, Some(32)) => "Файл занят другой программой. Закройте её и повторите".into(),
        (_, Some(225)) => "Файл уже заблокировал Windows Defender".into(),
        _ => e.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze::Severity;

    fn setup(name: &str, data: &[u8]) -> (PathBuf, Quarantine, Detection) {
        let dir = std::env::temp_dir().join(format!("ff-q-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sample.bin");
        fs::write(&path, data).unwrap();
        let d = Detection {
            path,
            sha256: hex::encode(Sha256::digest(data)),
            size: data.len() as u64,
            severity: Severity::Malicious,
            score: 100,
            name: "x".into(),
            source: "t".into(),
            reasons: vec![],
        };
        (dir.clone(), Quarantine::new(dir.join("q")), d)
    }

    #[test]
    fn round_trip() {
        let data: Vec<u8> = (0..3_000_000u32).map(|i| i as u8).collect();
        let (dir, q, d) = setup("rt", &data);
        let item = q.add(&d).unwrap();
        assert!(!d.path.exists());
        assert_ne!(fs::read(q.blob(&item.id)).unwrap(), data);
        assert_eq!(q.list().len(), 1);

        fs::write(&d.path, "другой файл").unwrap();
        assert!(q.restore(&item.id).is_err());
        assert_eq!(fs::read_to_string(&d.path).unwrap(), "другой файл");
        fs::remove_file(&d.path).unwrap();

        q.restore(&item.id).unwrap();
        assert_eq!(fs::read(&d.path).unwrap(), data);
        assert!(q.list().is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn changed_file_is_left_alone() {
        let (dir, q, d) = setup("ch", b"before");
        fs::write(&d.path, b"after").unwrap();
        assert!(q.add(&d).is_err());
        assert_eq!(fs::read(&d.path).unwrap(), b"after");
        assert_eq!(fs::read_dir(dir.join("q")).unwrap().count(), 0);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn damaged_blob_is_not_restored_and_bad_ids_are_rejected() {
        let (dir, q, d) = setup("dm", b"payload");
        let item = q.add(&d).unwrap();
        fs::write(q.blob(&item.id), b"garbage").unwrap();
        assert!(q.restore(&item.id).is_err());
        assert!(!d.path.exists());
        assert!(q.delete(r"..\..\x").is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
