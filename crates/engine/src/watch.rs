//! Наблюдение за папками. Новый файл проверяется сразу после того, как его дописали.
//! Запуск файла наблюдение не блокирует: для этого нужен драйвер ядра.

use crate::analyze::{Detection, Engine, Mode, Scratch};
use crate::scan::is_cloud_only;
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

const QUIET: Duration = Duration::from_millis(1200);
const TICK: Duration = Duration::from_millis(300);

/// Наблюдение работает, пока жив этот объект.
pub struct Watch {
    _watcher: RecommendedWatcher,
    pub roots: Vec<PathBuf>,
}

impl Watch {
    pub fn start(
        engine: Arc<RwLock<Arc<Engine>>>,
        roots: Vec<PathBuf>,
        on_detection: impl Fn(Detection) + Send + 'static,
    ) -> Result<Watch, String> {
        let (tx, rx) = channel::<notify::Result<notify::Event>>();
        let mut watcher = notify::recommended_watcher(tx).map_err(|e| e.to_string())?;
        let roots: Vec<PathBuf> =
            roots.into_iter().filter(|r| watcher.watch(r, RecursiveMode::Recursive).is_ok()).collect();
        if roots.is_empty() {
            return Err("Не удалось открыть ни одну папку для наблюдения".into());
        }
        std::thread::spawn(move || {
            let mut scratch = Scratch::default();
            let mut pending: HashMap<PathBuf, Instant> = HashMap::new();
            loop {
                match rx.recv_timeout(TICK) {
                    Ok(Ok(ev)) if matches!(ev.kind, EventKind::Create(_) | EventKind::Modify(_)) => {
                        let due = Instant::now() + QUIET;
                        pending.extend(ev.paths.into_iter().map(|p| (p, due)));
                    }
                    Ok(_) | Err(RecvTimeoutError::Timeout) => {}
                    // Объект Watch удалён, наблюдение выключено.
                    Err(RecvTimeoutError::Disconnected) => return,
                }
                let now = Instant::now();
                let due: Vec<PathBuf> = pending.iter().filter(|(_, t)| **t <= now).map(|(p, _)| p.clone()).collect();
                for path in due {
                    pending.remove(&path);
                    let engine = engine.read().unwrap().clone();
                    let found = catch_unwind(AssertUnwindSafe(|| check(&engine, &path, &mut scratch)));
                    if let Ok(Some(d)) = found {
                        on_detection(d);
                    }
                }
            }
        });
        Ok(Watch { _watcher: watcher, roots })
    }
}

fn check(engine: &Engine, path: &Path, scratch: &mut Scratch) -> Option<Detection> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || is_cloud_only(&meta) {
        return None;
    }
    engine.scan_file(path, meta.len(), Mode::Smart, scratch, &mut |_| true).ok()?.detection
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hashdb::HashDb;
    use std::collections::HashSet;

    #[test]
    fn reports_new_suspicious_file_once() {
        let dir = std::env::temp_dir().join(format!("ff-watch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = Engine { db: HashDb::build(vec![]).into(), allow: HashSet::new() };
        let (tx, rx) = channel();
        let watch = Watch::start(Arc::new(RwLock::new(Arc::new(engine))), vec![dir.clone()], move |d| {
            let _ = tx.send(d);
        })
        .unwrap();

        std::fs::write(dir.join("ok.ps1"), "echo 1").unwrap();
        // Безвредный текст с образцами из правил.
        std::fs::write(dir.join("bad.ps1"), "rem -w hidden | certutil -decode | schtasks /create").unwrap();
        let d = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(d.path.ends_with("bad.ps1"));
        assert!(rx.recv_timeout(Duration::from_secs(2)).is_err());
        drop(watch);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
