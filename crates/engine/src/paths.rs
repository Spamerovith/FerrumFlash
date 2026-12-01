use std::path::{Path, PathBuf};

/// `%LOCALAPPDATA%\FerrumFlash`
pub fn data_dir() -> PathBuf {
    dirs::data_local_dir().unwrap_or_else(std::env::temp_dir).join("FerrumFlash")
}

pub fn startup_dir() -> Option<PathBuf> {
    dirs::config_dir().map(|p| p.join(r"Microsoft\Windows\Start Menu\Programs\Startup"))
}

/// Папки, куда чаще всего попадает вредоносный код. Используются быстрой проверкой.
pub fn quick_roots() -> Vec<PathBuf> {
    [dirs::download_dir(), dirs::desktop_dir(), dirs::config_dir(), Some(std::env::temp_dir())]
        .into_iter()
        .flatten()
        .filter(|p| p.is_dir())
        .collect()
}

/// Папки, за которыми следит наблюдение. Temp исключён: там тысячи событий в минуту.
pub fn watch_roots() -> Vec<PathBuf> {
    [dirs::download_dir(), dirs::desktop_dir(), startup_dir()].into_iter().flatten().filter(|p| p.is_dir()).collect()
}

/// Запись через временный файл: сбой посреди записи не портит прежние данные.
pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)
}
