//! Шифрование ключа abuse.ch через DPAPI. Расшифровать его может только та же учётная запись Windows.

#[cfg(windows)]
fn dpapi(data: &[u8], protect: bool) -> Option<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    let input = CRYPT_INTEGER_BLOB { cbData: data.len().try_into().ok()?, pbData: data.as_ptr().cast_mut() };
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    use std::ptr::{null, null_mut};
    // SAFETY: входной буфер только читается, выходной выделяет система, мы копируем его и освобождаем.
    unsafe {
        let ok = if protect {
            CryptProtectData(&input, null(), null(), null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        } else {
            CryptUnprotectData(&input, null_mut(), null(), null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        };
        if ok == 0 || out.pbData.is_null() {
            return None;
        }
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(out.pbData.cast());
        Some(v)
    }
}

#[cfg(not(windows))]
fn dpapi(_: &[u8], _: bool) -> Option<Vec<u8>> {
    None
}

pub fn seal(text: &str) -> Option<String> {
    dpapi(text.as_bytes(), true).map(hex::encode)
}

pub fn open(sealed: &str) -> Option<String> {
    String::from_utf8(dpapi(&hex::decode(sealed).ok()?, false)?).ok()
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn round_trip() {
        let s = super::seal("ключ").unwrap();
        assert!(!s.contains("ключ"));
        assert_eq!(super::open(&s).unwrap(), "ключ");
        assert!(super::open("00").is_none());
    }
}
