//! Инструмент автора: создаёт ключ обновлений и подписывает релиз.
//!
//! ff-release keygen <закрытый ключ> <открытый ключ>
//! ff-release sign <закрытый ключ> <exe> <версия> <файл с описанием> <папка результата>

use ff_update::{public_key, signed_bytes, verify, Manifest, Signer, SigningKey, MANIFEST, SIGNATURE};
use sha2::{Digest, Sha256};
use std::error::Error;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["keygen", private, public] => {
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed)?;
            let key = SigningKey::from_bytes(&seed);
            if let Some(dir) = Path::new(private).parent() {
                fs::create_dir_all(dir)?;
            }
            // create_new не даёт случайно затереть ключ. Без него выпустить обновление невозможно.
            File::create_new(private)?.write_all(hex::encode(seed).as_bytes())?;
            fs::write(public, hex::encode(key.verifying_key().to_bytes()))?;
            println!("Закрытый ключ: {private}");
        }
        ["sign", private, exe, version, notes, out] => {
            let mut seed = [0u8; 32];
            hex::decode_to_slice(fs::read_to_string(private)?.trim(), &mut seed)?;
            let key = SigningKey::from_bytes(&seed);
            if key.verifying_key() != public_key()? {
                return Err("Закрытый ключ не подходит к открытому ключу в программе".into());
            }
            let data = fs::read(exe)?;
            let manifest = Manifest {
                version: version.into(),
                size: data.len() as u64,
                sha256: hex::encode(Sha256::digest(&data)),
                notes: fs::read_to_string(notes)?.trim().into(),
            };
            let json = serde_json::to_vec_pretty(&manifest)?;
            let sig = hex::encode(key.sign(&signed_bytes(&json)).to_bytes());
            verify(&public_key()?, &json, &sig)?;
            fs::write(Path::new(out).join(MANIFEST), json)?;
            fs::write(Path::new(out).join(SIGNATURE), sig)?;
            println!("Подписана версия {version}, {} байт", manifest.size);
        }
        _ => {
            return Err(
                "Команды: keygen <закрытый> <открытый> | sign <закрытый> <exe> <версия> <описание> <папка>".into()
            )
        }
    }
    Ok(())
}
