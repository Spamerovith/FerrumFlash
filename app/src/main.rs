#![windows_subsystem = "windows"]

mod store;

use ff_engine::feeds::{self, FeedStatus};
use ff_engine::quarantine::{Item, Quarantine};
use ff_engine::scan::{Scan, Snapshot};
use ff_engine::watch::Watch;
use ff_engine::{disk, paths, secret, Detection, Engine, Mode};
use ff_update::Manifest;
use serde::Serialize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use store::{Settings, Threat};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, WindowEvent};
use tauri_plugin_dialog::DialogExt;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const UPDATE_EVERY: Duration = Duration::from_secs(30 * 60);
const UPDATE_RETRY: Duration = Duration::from_secs(60);
const DB_MAX_AGE: u64 = 6 * 3600;

struct App {
    /// Запоминается при запуске: после обновления под этим путём лежит уже новая версия.
    exe: PathBuf,
    engine: Arc<RwLock<Arc<Engine>>>,
    feeds: Mutex<Vec<FeedStatus>>,
    db_errors: Mutex<Vec<String>>,
    db_busy: AtomicBool,
    settings: Mutex<Settings>,
    scan: Mutex<Option<Scan>>,
    watch: Mutex<Option<Watch>>,
    threats: Mutex<Vec<Threat>>,
    update: Mutex<Option<Manifest>>,
    update_busy: AtomicBool,
}

#[derive(Serialize, Clone)]
struct State {
    version: &'static str,
    scanning: bool,
    watching: Vec<PathBuf>,
    watch_enabled: bool,
    feeds: Vec<FeedStatus>,
    db_total: usize,
    db_busy: bool,
    db_errors: Vec<String>,
    has_key: bool,
    threats: Vec<Threat>,
    quarantine: Vec<Item>,
    last_scan: Option<u64>,
    update: Option<Manifest>,
}

#[derive(Serialize, Clone)]
struct Progress {
    #[serde(flatten)]
    snapshot: Snapshot,
    /// Текущая скорость, байт/с. Считается только по прочитанным байтам.
    speed: f64,
    average: f64,
    peak: f64,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl App {
    fn state(&self) -> State {
        // Каждая блокировка снимается в своей строке. Внутри литерала структуры они жили бы
        // до конца выражения, и повторный захват settings привёл бы к взаимной блокировке.
        let (watch_enabled, has_key, last_scan) = {
            let s = self.settings.lock().unwrap();
            (s.watch, s.bazaar_key.is_some(), s.last_scan)
        };
        let scanning = self.scanning();
        let watching = self.watch.lock().unwrap().as_ref().map(|w| w.roots.clone()).unwrap_or_default();
        let feeds = self.feeds.lock().unwrap().clone();
        let db_total = self.engine.read().unwrap().db.len();
        let db_errors = self.db_errors.lock().unwrap().clone();
        let threats = self.threats.lock().unwrap().clone();
        let update = self.update.lock().unwrap().clone();
        State {
            version: VERSION,
            scanning,
            watching,
            watch_enabled,
            feeds,
            db_total,
            db_busy: self.db_busy.load(SeqCst),
            db_errors,
            has_key,
            threats,
            quarantine: Quarantine::default().list(),
            last_scan,
            update,
        }
    }

    fn scanning(&self) -> bool {
        self.scan.lock().unwrap().as_ref().is_some_and(|s| !s.finished())
    }

    /// Меняет настройки и сразу сохраняет их.
    fn edit_settings(&self, f: impl FnOnce(&mut Settings)) -> Result<(), String> {
        let mut s = self.settings.lock().unwrap();
        f(&mut s);
        store::save_settings(&s)
    }

    /// Меняет список угроз и сохраняет его, чтобы угрозы не забылись после перезапуска.
    fn edit_threats(&self, f: impl FnOnce(&mut Vec<Threat>)) {
        let mut t = self.threats.lock().unwrap();
        f(&mut t);
        store::save_threats(&t);
    }

    fn allow_hash(&self, sha256: &str) -> Result<(), String> {
        self.edit_settings(|s| {
            s.allow.insert(sha256.to_string());
        })?;
        let allow = self.settings.lock().unwrap().allow_hashes();
        let mut engine = self.engine.write().unwrap();
        *engine = Arc::new(Engine { db: engine.db.clone(), allow });
        Ok(())
    }

    fn reload_db(&self) {
        let (db, status) = feeds::load();
        let allow = self.settings.lock().unwrap().allow_hashes();
        *self.engine.write().unwrap() = Arc::new(Engine { db: Arc::new(db), allow });
        *self.feeds.lock().unwrap() = status;
    }
}

fn emit_state(app: &AppHandle) {
    let _ = app.emit("state", app.state::<App>().state());
}

fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

fn on_detection(app: &AppHandle, d: Detection) {
    let st = app.state::<App>();
    let id = format!("{}|{}", d.sha256, d.path.display());
    let mut added = false;
    st.edit_threats(|t| {
        // Файл по этому пути мог измениться. Оставляем только свежий результат.
        t.retain(|x| x.id == id || x.detection.path != d.path);
        if t.iter().all(|x| x.id != id) {
            t.push(Threat { id, detection: d });
            added = true;
        }
    });
    if added {
        emit_state(app);
    }
}

fn start_watch(app: &AppHandle) -> Result<(), String> {
    let st = app.state::<App>();
    let handle = app.clone();
    let watch = Watch::start(st.engine.clone(), paths::watch_roots(), move |d| {
        on_detection(&handle, d);
        show(&handle);
    })?;
    *st.watch.lock().unwrap() = Some(watch);
    Ok(())
}

fn refresh_db(app: &AppHandle) {
    let st = app.state::<App>();
    if st.db_busy.swap(true, SeqCst) {
        return;
    }
    emit_state(app);
    let key = st.settings.lock().unwrap().bazaar_key.as_deref().and_then(secret::open);
    let errors = feeds::download(key.as_deref());
    st.reload_db();
    *st.db_errors.lock().unwrap() = errors;
    st.db_busy.store(false, SeqCst);
    emit_state(app);
}

fn look_for_update(app: &AppHandle) -> Result<bool, String> {
    let found = ff_update::check(VERSION)?;
    let has = found.is_some();
    *app.state::<App>().update.lock().unwrap() = found;
    emit_state(app);
    Ok(has)
}

#[tauri::command(async)]
fn get_state(app: AppHandle) -> State {
    app.state::<App>().state()
}

/// `Ok(false)`: пользователь закрыл окно выбора папки.
#[tauri::command(async)]
fn start_scan(app: AppHandle, kind: String, paths: Vec<PathBuf>) -> Result<bool, String> {
    let (roots, mode) = match kind.as_str() {
        "quick" => (paths::quick_roots(), Mode::Smart),
        "full" => (disk::fixed_drives(), Mode::Full),
        "paths" if !paths.is_empty() => (paths, Mode::Full),
        "paths" => match app.dialog().file().blocking_pick_folder() {
            Some(p) => (vec![p.into_path().map_err(|e| e.to_string())?], Mode::Full),
            None => return Ok(false),
        },
        _ => return Err("Неизвестный вид проверки".into()),
    };
    // Иначе проверка недоступной папки закончилась бы сообщением «Готово».
    let roots: Vec<PathBuf> = roots.into_iter().filter(|r| r.exists()).collect();
    if roots.is_empty() {
        return Err("Папка недоступна. Выберите другую".into());
    }

    let st = app.state::<App>();
    let scan = {
        // Блокировка держится до запуска, чтобы двойной щелчок не начал две проверки.
        let mut slot = st.scan.lock().unwrap();
        if slot.as_ref().is_some_and(|s| !s.finished()) {
            return Err("Проверка уже идёт".into());
        }
        st.edit_threats(|t| t.retain(|x| x.detection.path.exists()));
        let handle = app.clone();
        let engine = st.engine.read().unwrap().clone();
        let scan = Scan::start(engine, roots, mode, move |d| on_detection(&handle, d));
        *slot = Some(scan.clone());
        scan
    };
    emit_state(&app);
    std::thread::spawn(move || report(&app, &scan));
    Ok(true)
}

/// Отправляет прогресс десять раз в секунду.
fn report(app: &AppHandle, scan: &Scan) {
    let mut window: std::collections::VecDeque<(Instant, u64)> = [(Instant::now(), 0)].into();
    let mut peak = 0f64;
    loop {
        std::thread::sleep(Duration::from_millis(100));
        let s = scan.snapshot();
        window.push_back((Instant::now(), s.read_bytes));
        // Скорость усредняется за последнюю секунду, поэтому пик не зависит от случайных скачков.
        while window.len() > 11 {
            window.pop_front();
        }
        let (t0, b0) = window[0];
        let speed = (s.read_bytes - b0) as f64 / t0.elapsed().as_secs_f64().max(0.001);
        if window.len() == 11 {
            peak = peak.max(speed);
        }
        let average = s.read_bytes as f64 / s.elapsed.max(0.001);
        let (finished, cancelled) = (s.finished, s.cancelled);
        let _ = app.emit("scan", Progress { snapshot: s, speed, average, peak: peak.max(average) });
        if finished {
            if !cancelled {
                let _ = app.state::<App>().edit_settings(|x| x.last_scan = Some(now()));
            }
            emit_state(app);
            return;
        }
    }
}

#[tauri::command(async)]
fn cancel_scan(app: AppHandle) {
    if let Some(s) = app.state::<App>().scan.lock().unwrap().as_ref() {
        s.cancel();
    }
}

/// Принимает номера обнаруженных угроз, а не пути: интерфейс не может указать произвольный файл.
#[tauri::command(async)]
fn quarantine_threats(app: AppHandle, ids: Vec<String>) -> Vec<String> {
    let st = app.state::<App>();
    let chosen: Vec<Threat> = st.threats.lock().unwrap().iter().filter(|t| ids.contains(&t.id)).cloned().collect();
    let mut errors = Vec::new();
    for t in chosen {
        let gone = match Quarantine::default().add(&t.detection) {
            Ok(_) => true,
            Err(e) => {
                let name = t.detection.path.file_name().unwrap_or_default().to_string_lossy().into_owned();
                errors.push(format!("{name}: {e}"));
                !t.detection.path.exists()
            }
        };
        if gone {
            st.edit_threats(|list| list.retain(|x| x.id != t.id));
        }
    }
    emit_state(&app);
    errors
}

#[tauri::command(async)]
fn allow_threat(app: AppHandle, id: String) -> Result<(), String> {
    let st = app.state::<App>();
    let sha = st.threats.lock().unwrap().iter().find(|t| t.id == id).map(|t| t.detection.sha256.clone());
    let sha = sha.ok_or("Этой угрозы уже нет в списке")?;
    st.allow_hash(&sha)?;
    st.edit_threats(|t| t.retain(|x| x.detection.sha256 != sha));
    emit_state(&app);
    Ok(())
}

/// Возвращённый файл становится разрешённым, иначе наблюдение сразу найдёт его снова.
#[tauri::command(async)]
fn restore_item(app: AppHandle, id: String) -> Result<(), String> {
    let st = app.state::<App>();
    let q = Quarantine::default();
    let item = q.list().into_iter().find(|i| i.id == id).ok_or("Файла уже нет в карантине")?;
    // Сначала проверяем, что файл вернулся. Иначе неудачная попытка разрешила бы вредоносный хеш.
    q.restore(&item.id)?;
    let result = st.allow_hash(&item.detection.sha256);
    emit_state(&app);
    result
}

#[tauri::command(async)]
fn delete_item(app: AppHandle, id: String) -> Result<(), String> {
    let result = Quarantine::default().delete(&id);
    emit_state(&app);
    result
}

#[tauri::command(async)]
fn update_db(app: AppHandle) {
    refresh_db(&app);
}

#[tauri::command(async)]
fn set_watch(app: AppHandle, on: bool) -> Result<(), String> {
    let st = app.state::<App>();
    let result = if on {
        start_watch(&app)
    } else {
        *st.watch.lock().unwrap() = None;
        Ok(())
    };
    if result.is_ok() {
        st.edit_settings(|s| s.watch = on)?;
    }
    emit_state(&app);
    result
}

/// Пустая строка удаляет ключ.
#[tauri::command(async)]
fn set_key(app: AppHandle, key: String) -> Result<(), String> {
    let key = key.trim();
    // Ключ подставляется в путь URL, поэтому разрешаем только безопасные символы.
    if !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') || key.len() > 128 {
        return Err("В ключе могут быть только латинские буквы, цифры, дефис и подчёркивание".into());
    }
    let sealed = match key {
        "" => None,
        k => Some(secret::seal(k).ok_or("Windows не смогла зашифровать ключ")?),
    };
    app.state::<App>().edit_settings(|s| s.bazaar_key = sealed)?;
    refresh_db(&app);
    Ok(())
}

#[tauri::command(async)]
fn check_update(app: AppHandle) -> Result<bool, String> {
    look_for_update(&app)
}

#[tauri::command(async)]
fn install_update(app: AppHandle) -> Result<(), String> {
    let st = app.state::<App>();
    if st.scanning() {
        return Err("Дождитесь конца проверки или остановите её".into());
    }
    let manifest = st.update.lock().unwrap().clone().ok_or("Обновление не найдено")?;
    if st.update_busy.swap(true, SeqCst) {
        return Err("Обновление уже загружается".into());
    }
    let result = (|| {
        let mut sent = Instant::now();
        let new = ff_update::download(&manifest, &st.exe, |n| {
            if sent.elapsed() > Duration::from_millis(80) || n == manifest.size {
                sent = Instant::now();
                let _ = app.emit("update-progress", n as f64 / manifest.size as f64);
            }
        })?;
        ff_update::install(&new, &st.exe)?;
        // Освобождаем замок, чтобы новая версия не приняла себя за вторую копию.
        tauri_plugin_single_instance::destroy(&app);
        std::process::Command::new(&st.exe).spawn().map_err(|e| {
            format!("Обновление установлено, но программа не перезапустилась: {e}. Откройте её вручную")
        })?;
        Ok(())
    })();
    st.update_busy.store(false, SeqCst);
    if result.is_ok() {
        app.exit(0);
    }
    result
}

fn build_tray(app: &tauri::App) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "Открыть FerrumFlash", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Выйти", true, None::<&str>)?;
    let mut tray = TrayIconBuilder::new()
        .tooltip("FerrumFlash")
        .menu(&Menu::with_items(app, &[&open, &quit])?)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, e| match e.id().as_ref() {
            "open" => show(app),
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, e| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                show(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)?;
    Ok(())
}

fn background(app: AppHandle) {
    let a = app.clone();
    let exe = a.state::<App>().exe.clone();
    // Отдельный поток: прежний файл может быть ещё занят, а проверка обновлений ждать не должна.
    std::thread::spawn(move || ff_update::cleanup(&exe));
    std::thread::spawn(move || loop {
        // Фоновая проверка не отвлекает ошибками. После разового сбоя связи скоро пробуем снова.
        let pause = if look_for_update(&a).is_ok() { UPDATE_EVERY } else { UPDATE_RETRY };
        std::thread::sleep(pause);
    });
    std::thread::spawn(move || loop {
        let stale = {
            let st = app.state::<App>();
            let feeds = st.feeds.lock().unwrap();
            let oldest = feeds.iter().filter(|f| !f.needs_key).map(|f| f.updated.unwrap_or(0)).min();
            now().saturating_sub(oldest.unwrap_or(0)) > DB_MAX_AGE
        };
        if stale {
            refresh_db(&app);
        }
        std::thread::sleep(Duration::from_secs(15 * 60));
    });
}

fn main() {
    let settings = store::load_settings();
    let (db, status) = feeds::load();
    let engine = Engine { db: Arc::new(db), allow: settings.allow_hashes() };
    let state = App {
        exe: std::env::current_exe().expect("путь к программе"),
        engine: Arc::new(RwLock::new(Arc::new(engine))),
        feeds: Mutex::new(status),
        db_errors: Mutex::default(),
        db_busy: AtomicBool::new(false),
        settings: Mutex::new(settings),
        scan: Mutex::default(),
        watch: Mutex::default(),
        threats: Mutex::new(store::load_threats()),
        update: Mutex::default(),
        update_busy: AtomicBool::new(false),
    };

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| show(app)))
        .plugin(tauri_plugin_dialog::init())
        .manage(state)
        .setup(|app| {
            build_tray(app)?;
            let handle = app.handle().clone();
            if handle.state::<App>().settings.lock().unwrap().watch {
                // При ошибке интерфейс покажет, что наблюдение не работает.
                let _ = start_watch(&handle);
            }
            background(handle);
            Ok(())
        })
        .on_window_event(|w, e| {
            if let WindowEvent::CloseRequested { api, .. } = e {
                // Пока наблюдение работает, закрытое окно уходит в область уведомлений.
                if w.state::<App>().watch.lock().unwrap().is_some() {
                    api.prevent_close();
                    let _ = w.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_state,
            start_scan,
            cancel_scan,
            quarantine_threats,
            allow_threat,
            restore_item,
            delete_item,
            update_db,
            set_watch,
            set_key,
            check_update,
            install_update
        ])
        .run(tauri::generate_context!())
        .expect("не удалось запустить FerrumFlash");
}
