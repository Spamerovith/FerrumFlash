//! Конвейер: обход папок и проверка файлов идут одновременно, отдельно для каждого диска.

use crate::analyze::{Detection, Engine, Mode, Scratch};
use crate::{disk, paths};
use crossbeam_channel::{unbounded, Receiver, Sender};
use ignore::{WalkBuilder, WalkState};
use serde::Serialize;
use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Облачный файл, которого нет на диске. Чтение запустило бы его загрузку.
const RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
const OFFLINE: u32 = 0x1000;

#[derive(Default)]
struct Counters {
    found_files: AtomicU64,
    found_bytes: AtomicU64,
    done_files: AtomicU64,
    /// Размер обработанных файлов. Нужен только для прогресса.
    done_bytes: AtomicU64,
    /// Действительно прочитанные байты. Только по ним считается скорость.
    read_bytes: AtomicU64,
    skipped: AtomicU64,
    errors: AtomicU64,
    partial: AtomicU64,
    threats: AtomicU64,
    walking: AtomicBool,
    cancel: AtomicBool,
    finished: AtomicBool,
    current: Mutex<PathBuf>,
}

#[derive(Serialize, Clone, Debug)]
pub struct Snapshot {
    pub found_files: u64,
    pub found_bytes: u64,
    pub done_files: u64,
    pub done_bytes: u64,
    pub read_bytes: u64,
    pub skipped: u64,
    pub errors: u64,
    pub partial: u64,
    pub threats: u64,
    /// Список файлов ещё собирается, поэтому процент пока неизвестен.
    pub walking: bool,
    pub finished: bool,
    pub cancelled: bool,
    pub current: String,
    pub elapsed: f64,
}

#[derive(Clone)]
pub struct Scan {
    c: Arc<Counters>,
    started: Instant,
    elapsed: Arc<Mutex<Option<Duration>>>,
}

type Job = (Box<Path>, u64);

impl Scan {
    /// Запускает проверку в фоне. `on_detection` вызывается из рабочих потоков.
    pub fn start(
        engine: Arc<Engine>,
        roots: Vec<PathBuf>,
        mode: Mode,
        on_detection: impl Fn(Detection) + Send + Sync + 'static,
    ) -> Scan {
        let scan =
            Scan { c: Arc::new(Counters::default()), started: Instant::now(), elapsed: Arc::new(Mutex::new(None)) };
        scan.c.walking.store(true, Relaxed);
        disk::keep_background_speed();

        let mut groups: BTreeMap<Option<char>, Vec<PathBuf>> = BTreeMap::new();
        for root in dedupe_roots(roots) {
            groups.entry(disk::drive_letter(&root)).or_default().push(root);
        }
        let s = scan.clone();
        std::thread::spawn(move || {
            let c = &s.c;
            let (engine, on_detection) = (&*engine, &on_detection);
            std::thread::scope(|scope| {
                let mut walkers = Vec::new();
                for (drive, roots) in groups {
                    let workers = disk::workers_for(drive);
                    let (tx, rx) = unbounded::<Job>();
                    walkers.push(scope.spawn(move || walk(&roots, workers.min(8), tx, c)));
                    for _ in 0..workers {
                        let rx = rx.clone();
                        scope.spawn(move || work(engine, mode, rx, c, on_detection));
                    }
                }
                for w in walkers {
                    let _ = w.join();
                }
                c.walking.store(false, Relaxed);
            });
            *s.elapsed.lock().unwrap() = Some(s.started.elapsed());
            c.finished.store(true, Relaxed);
        });
        scan
    }

    pub fn cancel(&self) {
        self.c.cancel.store(true, Relaxed);
    }

    pub fn finished(&self) -> bool {
        self.c.finished.load(Relaxed)
    }

    pub fn snapshot(&self) -> Snapshot {
        let c = &self.c;
        let get = |a: &AtomicU64| a.load(Relaxed);
        // finished читается первым: иначе итоговый снимок мог бы получить старые счётчики.
        let finished = self.finished();
        let elapsed = self.elapsed.lock().unwrap().unwrap_or_else(|| self.started.elapsed());
        Snapshot {
            found_files: get(&c.found_files),
            found_bytes: get(&c.found_bytes),
            done_files: get(&c.done_files),
            done_bytes: get(&c.done_bytes),
            read_bytes: get(&c.read_bytes),
            skipped: get(&c.skipped),
            errors: get(&c.errors),
            partial: get(&c.partial),
            threats: get(&c.threats),
            walking: c.walking.load(Relaxed),
            finished,
            cancelled: c.cancel.load(Relaxed),
            current: c.current.lock().unwrap().to_string_lossy().into_owned(),
            elapsed: elapsed.as_secs_f64(),
        }
    }
}

/// Убирает папки, вложенные в другие выбранные, чтобы не проверять файлы дважды.
fn dedupe_roots(roots: Vec<PathBuf>) -> Vec<PathBuf> {
    let key = |p: &Path| PathBuf::from(p.to_string_lossy().to_lowercase());
    let mut roots: Vec<(PathBuf, PathBuf)> = roots.into_iter().map(|p| (key(&p), p)).collect();
    roots.sort();
    let mut out: Vec<(PathBuf, PathBuf)> = Vec::new();
    for r in roots {
        if !out.iter().any(|o| r.0.starts_with(&o.0)) {
            out.push(r);
        }
    }
    out.into_iter().map(|r| r.1).collect()
}

fn walk(roots: &[PathBuf], threads: usize, tx: Sender<Job>, c: &Counters) {
    let Some((first, rest)) = roots.split_first() else { return };
    let mut b = WalkBuilder::new(first);
    for r in rest {
        b.add(r);
    }
    // Антивирус обязан видеть скрытые файлы и не подчиняться .gitignore.
    b.standard_filters(false).follow_links(false).threads(threads);
    let quarantine = paths::data_dir().join("quarantine");
    b.filter_entry(move |e| e.path() != quarantine);
    b.build_parallel().run(|| {
        let tx = tx.clone();
        Box::new(move |entry| {
            if c.cancel.load(Relaxed) {
                return WalkState::Quit;
            }
            let Ok(entry) = entry else {
                c.errors.fetch_add(1, Relaxed);
                return WalkState::Continue;
            };
            if !entry.file_type().is_some_and(|t| t.is_file()) {
                return WalkState::Continue;
            }
            let Ok(meta) = entry.metadata() else {
                c.errors.fetch_add(1, Relaxed);
                return WalkState::Continue;
            };
            if is_cloud_only(&meta) {
                c.skipped.fetch_add(1, Relaxed);
            } else if meta.len() > 0 {
                c.found_files.fetch_add(1, Relaxed);
                c.found_bytes.fetch_add(meta.len(), Relaxed);
                let _ = tx.send((entry.into_path().into_boxed_path(), meta.len()));
            }
            WalkState::Continue
        })
    });
}

#[cfg(windows)]
pub(crate) fn is_cloud_only(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes() & (RECALL_ON_DATA_ACCESS | OFFLINE) != 0
}
#[cfg(not(windows))]
pub(crate) fn is_cloud_only(_: &std::fs::Metadata) -> bool {
    let _ = (RECALL_ON_DATA_ACCESS, OFFLINE);
    false
}

fn work(engine: &Engine, mode: Mode, rx: Receiver<Job>, c: &Counters, on_detection: &(dyn Fn(Detection) + Sync)) {
    disk::lower_thread_priority();
    let mut scratch = Scratch::default();
    for (path, size) in rx {
        if c.cancel.load(Relaxed) {
            return;
        }
        if let Ok(mut cur) = c.current.try_lock() {
            cur.clone_from(&path.to_path_buf());
        }
        let mut counted = 0u64;
        let result = catch_unwind(AssertUnwindSafe(|| {
            engine.scan_file(&path, size, mode, &mut scratch, &mut |n| {
                c.read_bytes.fetch_add(n, Relaxed);
                // Файл мог вырасти после обхода. Прогресс не должен превысить 100 %.
                let step = n.min(size - counted);
                counted += step;
                c.done_bytes.fetch_add(step, Relaxed);
                !c.cancel.load(Relaxed)
            })
        }));
        c.done_bytes.fetch_add(size - counted, Relaxed);
        c.done_files.fetch_add(1, Relaxed);
        match result {
            Ok(Ok(out)) => {
                if out.partial {
                    c.partial.fetch_add(1, Relaxed);
                }
                if let Some(d) = out.detection {
                    c.threats.fetch_add(1, Relaxed);
                    on_detection(d);
                }
            }
            // Файл занят, нет прав или разбор завершился паникой.
            _ => {
                c.errors.fetch_add(1, Relaxed);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hashdb::{Entry, HashDb};
    use sha2::{Digest, Sha256};
    use std::collections::HashSet;

    fn wait(s: &Scan) -> Snapshot {
        while !s.finished() {
            std::thread::sleep(Duration::from_millis(5));
        }
        s.snapshot()
    }

    #[test]
    fn scans_tree_and_finds_planted_file() {
        let dir = std::env::temp_dir().join(format!("ff-scan-{}", std::process::id()));
        std::fs::create_dir_all(dir.join(".hidden/deep")).unwrap();
        std::fs::write(dir.join(".gitignore"), "*").unwrap();
        for i in 0..50 {
            std::fs::write(dir.join(format!("f{i}.bin")), vec![i as u8; 1000]).unwrap();
        }
        std::fs::write(dir.join("empty"), "").unwrap();
        std::fs::write(dir.join(".hidden/deep/x.bin"), b"planted sample").unwrap();

        let entry = Entry { hash: Sha256::digest(b"planted sample").into(), label: None };
        let engine =
            Arc::new(Engine { db: HashDb::build(vec![("t".into(), vec![entry])]).into(), allow: HashSet::new() });
        let found = Arc::new(Mutex::new(Vec::new()));
        let sink = found.clone();
        let roots = vec![dir.clone(), dir.join(".hidden")];
        let s = wait(&Scan::start(engine, roots, Mode::Full, move |d| sink.lock().unwrap().push(d)));

        assert_eq!((s.found_files, s.done_files, s.threats, s.errors), (52, 52, 1, 0));
        assert_eq!(s.done_bytes, s.found_bytes);
        assert_eq!(s.read_bytes, s.found_bytes);
        assert!(found.lock().unwrap()[0].path.ends_with("x.bin"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn nested_roots_are_merged() {
        let r = dedupe_roots(vec!["C:\\Users\\a\\Temp".into(), "c:\\users\\A".into(), "C:\\Users\\ab".into()]);
        assert_eq!(r, [PathBuf::from("c:\\users\\A"), PathBuf::from("C:\\Users\\ab")]);
    }
}
