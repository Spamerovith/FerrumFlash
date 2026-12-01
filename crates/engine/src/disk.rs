//! Сведения о дисках. На HDD параллельное чтение заставляет головку метаться и замедляет проверку.

use std::path::{Component, Path, PathBuf, Prefix};

/// Буква диска, если путь локальный.
pub fn drive_letter(path: &Path) -> Option<char> {
    match path.components().next()? {
        Component::Prefix(p) => match p.kind() {
            Prefix::Disk(c) | Prefix::VerbatimDisk(c) => Some(c.to_ascii_uppercase() as char),
            _ => None,
        },
        _ => None,
    }
}

pub fn workers_for(drive: Option<char>) -> usize {
    let cores = std::thread::available_parallelism().map_or(4, |n| n.get());
    match drive {
        Some(c) if seek_penalty(c) == Some(true) => 2,
        Some(_) => cores,
        // Сетевая папка: упираемся в сеть, а не в процессор.
        None => cores.min(4),
    }
}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// `Some(true)` для HDD, `Some(false)` для SSD. Права администратора не нужны.
#[cfg(windows)]
pub fn seek_penalty(drive: char) -> Option<bool> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
    use windows_sys::Win32::System::Ioctl::{
        PropertyStandardQuery, StorageDeviceSeekPenaltyProperty, DEVICE_SEEK_PENALTY_DESCRIPTOR,
        IOCTL_STORAGE_QUERY_PROPERTY, STORAGE_PROPERTY_QUERY,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    let name = wide(&format!(r"\\.\{drive}:"));
    // SAFETY: строка завершена нулём, размеры буферов соответствуют структурам, описатель закрывается.
    unsafe {
        let h = CreateFileW(
            name.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        );
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut query: STORAGE_PROPERTY_QUERY = std::mem::zeroed();
        query.PropertyId = StorageDeviceSeekPenaltyProperty;
        query.QueryType = PropertyStandardQuery;
        let mut out: DEVICE_SEEK_PENALTY_DESCRIPTOR = std::mem::zeroed();
        let mut got = 0u32;
        let ok = DeviceIoControl(
            h,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&raw const query).cast(),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            (&raw mut out).cast(),
            size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() as u32,
            &mut got,
            std::ptr::null_mut(),
        );
        CloseHandle(h);
        (ok != 0).then_some(out.IncursSeekPenalty as u8 != 0)
    }
}

/// Корни всех встроенных дисков. Съёмные и сетевые диски в полную проверку не входят.
#[cfg(windows)]
pub fn fixed_drives() -> Vec<PathBuf> {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    const DRIVE_FIXED: u32 = 3;
    ('A'..='Z')
        .map(|c| format!("{c}:\\"))
        // SAFETY: строка завершена нулём.
        .filter(|root| unsafe { GetDriveTypeW(wide(root).as_ptr()) } == DRIVE_FIXED)
        .map(PathBuf::from)
        .collect()
}

/// Сканирование не должно мешать работе за компьютером.
#[cfg(windows)]
pub fn lower_thread_priority() {
    use windows_sys::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL};
    // SAFETY: псевдоописатель текущего потока всегда действителен.
    unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    }
}

/// Windows замедляет программы, чьё окно свёрнуто или закрыто другим. Проверке это ни к чему.
#[cfg(windows)]
pub fn keep_background_speed() {
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, ProcessPowerThrottling, SetProcessInformation, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_STATE,
    };
    let state = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
        StateMask: 0,
    };
    // SAFETY: псевдоописатель процесса всегда действителен, размер соответствует структуре.
    unsafe {
        SetProcessInformation(
            GetCurrentProcess(),
            ProcessPowerThrottling,
            (&raw const state).cast(),
            size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        );
    }
}

#[cfg(not(windows))]
pub fn keep_background_speed() {}
#[cfg(not(windows))]
pub fn seek_penalty(_: char) -> Option<bool> {
    None
}
#[cfg(not(windows))]
pub fn fixed_drives() -> Vec<PathBuf> {
    vec![PathBuf::from("/")]
}
#[cfg(not(windows))]
pub fn lower_thread_priority() {}
