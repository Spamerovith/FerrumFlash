//! Проверка цифровой подписи. Вызывается только для файлов, которые уже вызвали подозрение,
//! поэтому почти не влияет на скорость.

use std::path::Path;

#[cfg(not(windows))]
pub fn is_trusted(_: &Path) -> bool {
    false
}

/// Подпись внутри файла либо запись в системном каталоге Windows.
#[cfg(windows)]
pub fn is_trusted(path: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    embedded_signature(&wide) || in_system_catalog(path)
}

#[cfg(windows)]
fn embedded_signature(path: &[u16]) -> bool {
    use windows_sys::Win32::Security::WinTrust::*;
    // SAFETY: структуры обнулены и заполнены по документации WinVerifyTrust, указатели живут
    // до конца функции, состояние освобождается вторым вызовом.
    unsafe {
        let mut file: WINTRUST_FILE_INFO = std::mem::zeroed();
        file.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
        file.pcwszFilePath = path.as_ptr();

        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut file;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        // Без обращений в сеть: проверка не должна зависать.
        data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let none = std::ptr::null_mut();
        let status = WinVerifyTrust(none, &mut action, (&raw mut data).cast());
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(none, &mut action, (&raw mut data).cast());
        status == 0
    }
}

/// Многие файлы Windows подписаны не сами, а через каталог. Менять его может только администратор.
#[cfg(windows)]
fn in_system_catalog(path: &Path) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Security::Cryptography::Catalog::*;
    let Ok(file) = std::fs::File::open(path) else { return false };
    let alg: Vec<u16> = "SHA256\0".encode_utf16().collect();
    // SAFETY: описатель файла жив до конца функции, размер хеша запрашивается заранее,
    // оба контекста каталога освобождаются.
    unsafe {
        let mut admin = 0isize;
        if CryptCATAdminAcquireContext2(&mut admin, std::ptr::null(), alg.as_ptr(), std::ptr::null(), 0) == 0 {
            return false;
        }
        let handle = file.as_raw_handle();
        let mut len = 0u32;
        CryptCATAdminCalcHashFromFileHandle2(admin, handle, &mut len, std::ptr::null_mut(), 0);
        let mut hash = vec![0u8; len as usize];
        let mut found = false;
        if len > 0 && CryptCATAdminCalcHashFromFileHandle2(admin, handle, &mut len, hash.as_mut_ptr(), 0) != 0 {
            let cat = CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), len, 0, std::ptr::null_mut());
            if cat != 0 {
                found = true;
                CryptCATAdminReleaseCatalogContext(admin, cat, 0);
            }
        }
        CryptCATAdminReleaseContext(admin, 0);
        found
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn system_files_are_trusted_and_own_test_binary_is_not() {
        assert!(is_trusted(Path::new(r"C:\Windows\System32\notepad.exe")));
        assert!(is_trusted(Path::new(r"C:\Windows\System32\kernel32.dll")));
        assert!(!is_trusted(&std::env::current_exe().unwrap()));
        assert!(!is_trusted(Path::new(r"C:\нет\такого.exe")));
    }
}
