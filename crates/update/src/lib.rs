//! Обновление через GitHub Releases.
//!
//! Подписан манифест, а в нём записаны версия, размер и SHA-256 программы. Поэтому даже тот,
//! кто получит доступ к релизам, не сможет подсунуть чужой файл или выдать старую версию
//! за новую. Закрытый ключ хранится только у автора.

use ed25519_dalek::{Signature, VerifyingKey};
pub use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const REPO: &str = "Spamerovith/FerrumFlash";
pub const EXE: &str = "FerrumFlash.exe";
pub const MANIFEST: &str = "latest.json";
pub const SIGNATURE: &str = "latest.json.sig";
/// Открытый ключ в hex. Соответствующий закрытый ключ в репозиторий не попадает.
const PUBLIC_KEY: &str = include_str!("../update-key.pub");
/// Подпись манифеста нельзя выдать за подпись чего-либо другого.
const CONTEXT: &[u8] = b"FerrumFlash update manifest v1\n";
const MAX_EXE: u64 = 200 * 1024 * 1024;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Manifest {
    pub version: String,
    pub size: u64,
    pub sha256: String,
    pub notes: String,
}

pub fn signed_bytes(manifest: &[u8]) -> Vec<u8> {
    [CONTEXT, manifest].concat()
}

pub fn public_key() -> Result<VerifyingKey, String> {
    parse_key(PUBLIC_KEY)
}

fn parse_key(hex_key: &str) -> Result<VerifyingKey, String> {
    let mut raw = [0u8; 32];
    hex::decode_to_slice(hex_key.trim(), &mut raw).map_err(|_| "Ключ обновлений повреждён")?;
    VerifyingKey::from_bytes(&raw).map_err(|_| "Ключ обновлений повреждён".into())
}

/// Проверяет подпись и возвращает манифест. Содержимое разбирается только после проверки.
pub fn verify(key: &VerifyingKey, manifest: &[u8], sig_hex: &str) -> Result<Manifest, String> {
    let bad = || "Подпись обновления недействительна. Обновление отменено".to_string();
    let mut raw = [0u8; 64];
    hex::decode_to_slice(sig_hex.trim(), &mut raw).map_err(|_| bad())?;
    key.verify_strict(&signed_bytes(manifest), &Signature::from_bytes(&raw)).map_err(|_| bad())?;
    let m: Manifest = serde_json::from_slice(manifest).map_err(|_| "Описание обновления повреждено")?;
    // Версия подставляется в адрес загрузки, поэтому принимаем только корректный semver.
    semver::Version::parse(&m.version).map_err(|_| "Неверный номер версии в обновлении")?;
    if m.size == 0 || m.size > MAX_EXE {
        return Err("Неверный размер обновления".into());
    }
    Ok(m)
}

pub fn is_newer(candidate: &str, current: &str) -> bool {
    match (semver::Version::parse(candidate), semver::Version::parse(current)) {
        (Ok(a), Ok(b)) => a > b,
        _ => false,
    }
}

fn agent(timeout: u64) -> ureq::Agent {
    let tls = ureq::tls::TlsConfig::builder().provider(ureq::tls::TlsProvider::NativeTls).build();
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(timeout)))
        .https_only(true)
        .user_agent("FerrumFlash")
        .tls_config(tls)
        .build()
        .into()
}

fn net(e: ureq::Error) -> String {
    match e {
        ureq::Error::StatusCode(c) => format!("GitHub ответил {c}"),
        e => format!("Нет связи с GitHub ({e})"),
    }
}

/// `Ok(None)`: новой версии нет или релизов ещё не было.
pub fn check(current: &str) -> Result<Option<Manifest>, String> {
    let agent = agent(20);
    let get = |name: &str| -> Result<Option<Vec<u8>>, String> {
        match agent.get(format!("https://github.com/{REPO}/releases/latest/download/{name}")).call() {
            Ok(mut r) => r.body_mut().with_config().limit(64 * 1024).read_to_vec().map(Some).map_err(net),
            Err(ureq::Error::StatusCode(404)) => Ok(None),
            Err(e) => Err(net(e)),
        }
    };
    let Some(manifest) = get(MANIFEST)? else { return Ok(None) };
    let Some(sig) = get(SIGNATURE)? else {
        return Err("В релизе нет подписи. Обновление отменено".into());
    };
    let m = verify(&public_key()?, &manifest, &String::from_utf8_lossy(&sig))?;
    Ok(is_newer(&m.version, current).then_some(m))
}

/// Скачивает новую версию рядом с программой и проверяет размер и SHA-256.
pub fn download(m: &Manifest, exe: &Path, mut progress: impl FnMut(u64)) -> Result<PathBuf, String> {
    let url = format!("https://github.com/{REPO}/releases/download/v{}/{EXE}", m.version);
    let mut res = agent(1800).get(url).call().map_err(net)?;
    let tmp = exe.with_extension("new");
    let saved = save_verified(&mut res.body_mut().as_reader(), m, &tmp, &mut progress);
    if saved.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    saved.map(|()| tmp)
}

fn save_verified(r: &mut dyn Read, m: &Manifest, tmp: &Path, progress: &mut dyn FnMut(u64)) -> Result<(), String> {
    let mut f = File::create(tmp).map_err(|e| format!("Не удалось записать обновление в папку программы: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    loop {
        let n = r.read(&mut buf).map_err(|e| format!("Загрузка прервана: {e}"))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > m.size {
            break;
        }
        hasher.update(&buf[..n]);
        f.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        progress(total);
    }
    f.sync_all().map_err(|e| e.to_string())?;
    if total != m.size || hex::encode(hasher.finalize()) != m.sha256 {
        return Err("Файл обновления не совпал с подписанным описанием. Обновление отменено".into());
    }
    Ok(())
}

fn old_path(exe: &Path) -> PathBuf {
    exe.with_extension("old")
}

/// Заменяет программу. Windows разрешает переименовать запущенный файл, но не удалить его.
pub fn install(new: &Path, exe: &Path) -> Result<(), String> {
    let old = old_path(exe);
    let _ = fs::remove_file(&old);
    fs::rename(exe, &old).map_err(|e| format!("Не удалось заменить программу: {e}"))?;
    if let Err(e) = fs::rename(new, exe) {
        // Возвращаем прежнюю версию, чтобы программа осталась рабочей.
        let _ = fs::rename(&old, exe);
        return Err(format!("Не удалось установить обновление: {e}"));
    }
    Ok(())
}

/// Удаляет прежнюю версию после перезапуска. Старый процесс мог ещё не завершиться.
pub fn cleanup(exe: &Path) {
    let old = old_path(exe);
    for _ in 0..120 {
        if !old.exists() || fs::remove_file(&old).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed(m: &Manifest, key: &SigningKey) -> (Vec<u8>, String) {
        let json = serde_json::to_vec(m).unwrap();
        let sig = hex::encode(key.sign(&signed_bytes(&json)).to_bytes());
        (json, sig)
    }

    fn manifest(data: &[u8]) -> Manifest {
        Manifest {
            version: "1.2.3".into(),
            size: data.len() as u64,
            sha256: hex::encode(Sha256::digest(data)),
            notes: "n".into(),
        }
    }

    #[test]
    fn accepts_only_authentic_manifest() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let m = manifest(b"exe");
        let (json, sig) = signed(&m, &key);
        assert_eq!(verify(&key.verifying_key(), &json, &format!("{sig}\r\n")).unwrap(), m);

        let forged = String::from_utf8(json.clone()).unwrap().replace("1.2.3", "9.9.9");
        assert!(verify(&key.verifying_key(), forged.as_bytes(), &sig).is_err());
        assert!(verify(&SigningKey::from_bytes(&[8; 32]).verifying_key(), &json, &sig).is_err());
        assert!(verify(&key.verifying_key(), &json, "").is_err());
        // Подпись без контекста не подходит.
        let raw = hex::encode(key.sign(&json).to_bytes());
        assert!(verify(&key.verifying_key(), &json, &raw).is_err());
    }

    #[test]
    fn rejects_version_that_would_change_url() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let (json, sig) = signed(&Manifest { version: "1.0.0/../../x".into(), ..manifest(b"a") }, &key);
        assert!(verify(&key.verifying_key(), &json, &sig).is_err());
    }

    #[test]
    fn compares_versions_numerically() {
        assert!(is_newer("0.10.0", "0.9.9"));
        assert!(!is_newer("0.1.0", "0.1.0"));
        assert!(!is_newer("0.0.9", "0.1.0"));
        assert!(!is_newer("мусор", "0.1.0"));
    }

    #[test]
    fn download_must_match_manifest_and_install_swaps_files() {
        let dir = std::env::temp_dir().join(format!("ff-upd-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("App.exe");
        let new = dir.join("App.new");
        fs::write(&exe, b"old").unwrap();
        let m = manifest(b"new version");
        for bad in [&b"new versioN"[..], b"new", b"new version and more"] {
            assert!(save_verified(&mut &bad[..], &m, &new, &mut |_| {}).is_err());
        }
        save_verified(&mut &b"new version"[..], &m, &new, &mut |_| {}).unwrap();
        install(&new, &exe).unwrap();
        assert_eq!(fs::read(&exe).unwrap(), b"new version");
        cleanup(&exe);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);

        // Если новый файл пропал, прежняя версия остаётся на месте.
        assert!(install(&new, &exe).is_err());
        assert_eq!(fs::read(&exe).unwrap(), b"new version");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn embedded_key_is_valid() {
        public_key().unwrap();
    }
}
