//! Консольная версия движка для проверки папок и честных замеров скорости.

use ff_engine::analyze::Scratch;
use ff_engine::{disk, feeds, scan::Scan, Engine, Mode};
use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const HELP: &str = "ferrumflash-cli scan [--full] <папка>...   проверить папки
ferrumflash-cli bench                        скорость движка в памяти, без диска
ferrumflash-cli update                       скачать публичные базы";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("scan") => scan(&args[1..]),
        Some("bench") => bench(),
        Some("update") => {
            let errors = feeds::download(None);
            for f in feeds::load().1 {
                println!("{:<16} {:>8} записей", f.name, f.entries);
            }
            errors.iter().for_each(|e| eprintln!("{e}"));
            std::process::exit(i32::from(!errors.is_empty()));
        }
        _ => println!("{HELP}"),
    }
}

fn engine() -> Engine {
    Engine { db: feeds::load().0.into(), allow: HashSet::new() }
}

fn scan(args: &[String]) {
    let mode = if args.iter().any(|a| a == "--full") { Mode::Full } else { Mode::Smart };
    let roots: Vec<PathBuf> = args.iter().filter(|a| !a.starts_with("--")).map(PathBuf::from).collect();
    if roots.is_empty() {
        return println!("{HELP}");
    }
    for r in &roots {
        let drive = std::path::absolute(r).ok().and_then(|p| disk::drive_letter(&p));
        println!("{}: диск {drive:?}, потоков: {}", r.display(), disk::workers_for(drive));
    }
    let roots = roots.into_iter().map(|r| std::path::absolute(&r).unwrap_or(r)).collect();
    let engine = Arc::new(engine());
    println!("Записей в базе: {}", engine.db.len());
    let scan = Scan::start(engine, roots, mode, |d| {
        println!("[{:?} {}] {} ({})\n    {}", d.severity, d.score, d.path.display(), d.name, d.reasons.join("; "));
    });
    while !scan.finished() {
        std::thread::sleep(Duration::from_millis(20));
    }
    let s = scan.snapshot();
    println!(
        "Файлов: {}, прочитано: {:.2} ГБ за {:.2} с = {:.2} ГБ/с, {:.0} файлов/с",
        s.done_files,
        s.read_bytes as f64 / 1e9,
        s.elapsed,
        s.read_bytes as f64 / 1e9 / s.elapsed,
        s.done_files as f64 / s.elapsed
    );
    println!("Угроз: {}, ошибок: {}, пропущено: {}, частично: {}", s.threats, s.errors, s.skipped, s.partial);
}

/// Отдаёт заданное число байт, копируя их из памяти, как это делает кеш файловой системы.
struct Source<'a> {
    data: &'a [u8],
    left: usize,
}

impl Read for Source<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(self.left).min(self.data.len());
        buf[..n].copy_from_slice(&self.data[..n]);
        self.left -= n;
        Ok(n)
    }
}

fn bench() {
    let engine = engine();
    let mut seed = 1u32;
    let data: Vec<u8> = (0..1024 * 1024)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed as u8
        })
        .collect();
    println!("Только движок: файлы по 64 МБ из памяти, без диска и файловой системы.");
    let cores = disk::workers_for(Some('\0'));
    for threads in [1, cores] {
        let size = 64 * 1024 * 1024;
        let deadline = Instant::now() + Duration::from_secs(4);
        let started = Instant::now();
        let files: usize = std::thread::scope(|s| {
            let jobs: Vec<_> = (0..threads)
                .map(|_| {
                    s.spawn(|| {
                        let mut scratch = Scratch::default();
                        let mut n = 0;
                        while Instant::now() < deadline {
                            let mut src = Source { data: &data, left: size };
                            engine
                                .scan_reader(
                                    &mut src,
                                    Path::new("x.bin"),
                                    size as u64,
                                    Mode::Full,
                                    &mut scratch,
                                    &mut |_| true,
                                )
                                .unwrap();
                            n += 1;
                        }
                        n
                    })
                })
                .collect();
            jobs.into_iter().map(|j| j.join().unwrap()).sum()
        });
        let gbps = (files * size) as f64 / 1e9 / started.elapsed().as_secs_f64();
        println!("{threads:>3} потоков: {gbps:.2} ГБ/с");
    }
}
