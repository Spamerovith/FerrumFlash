"use strict";

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const win = window.__TAURI__.window.getCurrentWindow();

const $ = (id) => document.getElementById(id);
const reduced = matchMedia("(prefers-reduced-motion: reduce)");

/* ── Формат ─────────────────────────────────────────────────────────────── */

const rules = new Intl.PluralRules("ru");
const int = (n) => n.toLocaleString("ru-RU");
const plural = (n, one, few, many) => `${int(n)} ${{ one, few }[rules.select(n)] ?? many}`;
const fixed = (n, d) => n.toLocaleString("ru-RU", { minimumFractionDigits: d, maximumFractionDigits: d });
const gbps = (b) => fixed(b / 1e9, b >= 9.995e9 ? 1 : 2);

function bytes(b) {
  if (b >= 1e12) return `${fixed(b / 1e12, 2)} ТБ`;
  if (b >= 1e9) return `${fixed(b / 1e9, 1)} ГБ`;
  if (b >= 1e6) return `${fixed(b / 1e6, 0)} МБ`;
  if (b >= 1e3) return `${fixed(b / 1e3, 0)} КБ`;
  return `${b} Б`;
}

function clock(sec) {
  if (sec < 10) return `${fixed(sec, 1)} с`;
  const s = Math.floor(sec), h = Math.floor(s / 3600), m = Math.floor(s / 60) % 60;
  const pad = (n) => String(n).padStart(2, "0");
  return h ? `${h}:${pad(m)}:${pad(s % 60)}` : `${m}:${pad(s % 60)}`;
}

function ago(unix) {
  const min = Math.floor((Date.now() / 1000 - unix) / 60);
  if (min < 1) return "только что";
  if (min < 60) return `${plural(min, "минуту", "минуты", "минут")} назад`;
  if (min < 1440) return `${plural(Math.floor(min / 60), "час", "часа", "часов")} назад`;
  return `${plural(Math.floor(min / 1440), "день", "дня", "дней")} назад`;
}

/* ── Общие помощники ────────────────────────────────────────────────────── */

/** Создаёт элемент. Текст вставляется только как текст: имена файлов могут содержать разметку. */
function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
}

function icon(name) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("aria-hidden", "true");
  const use = document.createElementNS(ns, "use");
  use.setAttribute("href", `#i-${name}`);
  svg.append(use);
  return svg;
}

let toastTimer;
function toast(text) {
  $("toast").textContent = text;
  $("toast").hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => ($("toast").hidden = true), 7000);
}

/** Выполняет действие кнопки: блокирует её на время работы и показывает ошибку. */
async function act(button, task) {
  if (button.disabled) return;
  button.disabled = true;
  try {
    return await task();
  } catch (e) {
    toast(String(e));
  } finally {
    button.disabled = false;
  }
}

function button(label, task, accessible) {
  const b = el("button", { className: "btn small", textContent: label });
  b.setAttribute("aria-label", `${label}: ${accessible}`);
  b.onclick = () => act(b, task);
  return b;
}

const fileName = (p) => p.split(/[\\/]/).pop();

function confirmAction(title, text, yes) {
  const d = $("confirm");
  $("confirm-title").textContent = title;
  $("confirm-text").textContent = text;
  $("confirm-yes").textContent = yes;
  d.returnValue = "";
  d.showModal();
  $("confirm-no").focus();
  return new Promise((done) => d.addEventListener("close", () => done(d.returnValue === "yes"), { once: true }));
}
$("confirm-yes").onclick = () => $("confirm").close("yes");
$("confirm-no").onclick = () => $("confirm").close();

/* ── Цвет каления ───────────────────────────────────────────────────────── */

const STEEL = [143, 163, 181];
const HEAT = [STEEL, [196, 69, 47], [255, 116, 48], [255, 180, 84], [255, 241, 210]];

/** 0 даёт холодную сталь, 1 даёт белое каление. */
function heat(t, alpha = 1) {
  const x = Math.min(Math.max(t, 0), 1) * (HEAT.length - 1);
  const i = Math.min(Math.floor(x), HEAT.length - 2);
  const c = HEAT[i].map((v, k) => Math.round(v + (HEAT[i + 1][k] - v) * (x - i)));
  return `rgb(${c.join(" ")} / ${alpha})`;
}

/* ── Холсты ─────────────────────────────────────────────────────────────── */

function canvas(id) {
  const node = $(id);
  const ctx = node.getContext("2d");
  const size = { w: 0, h: 0 };
  new ResizeObserver(() => {
    const dpr = devicePixelRatio;
    size.w = node.clientWidth;
    size.h = node.clientHeight;
    node.width = Math.round(size.w * dpr);
    node.height = Math.round(size.h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    wake();
  }).observe(node);
  return { ctx, size };
}

const gauge = canvas("gauge-canvas");
const radar = canvas("radar-canvas");

// target приходит от движка, shown плавно догоняет его на экране.
const target = { speed: 0, progress: 0 };
const shown = { speed: 0, progress: 0, scale: 1 };
let scanning = false;
let walking = false;
let sweep = -Math.PI / 2;
let spin = 0;
let blips = [];
let frame = 0;
let last = 0;

const SCALES = [1, 2, 5, 10, 20, 50, 100];
const START = Math.PI * 0.75;
const SPAN = Math.PI * 1.5;
const TICKS = 90;

function arc(ctx, x, y, r, from, to, width, color) {
  ctx.beginPath();
  ctx.arc(x, y, r, from, to);
  ctx.lineWidth = width;
  ctx.strokeStyle = color;
  ctx.stroke();
}

function drawGauge() {
  const { ctx, size: { w, h } } = gauge;
  ctx.clearRect(0, 0, w, h);
  const x = w / 2, y = h / 2, R = Math.min(w, h) / 2 - 6;
  if (R < 60) return;
  ctx.lineCap = "round";

  // Внешнее кольцо: ход проверки.
  arc(ctx, x, y, R, 0, Math.PI * 2, 6, "rgb(255 255 255 / .09)");
  const top = -Math.PI / 2;
  if (scanning && walking) {
    arc(ctx, x, y, R, top + spin, top + spin + 0.7, 6, "#ffb454");
  } else if (shown.progress > 0.001) {
    arc(ctx, x, y, R, top, top + Math.PI * 2 * shown.progress, 6, "#ffb454");
  }

  // Внутренняя шкала: скорость.
  const level = Math.min(shown.speed / 1e9 / shown.scale, 1);
  const r1 = R - 18, r0 = r1 - Math.max(14, R * 0.085);
  for (let i = 0; i <= TICKS; i++) {
    const t = i / TICKS, a = START + SPAN * t, major = i % 18 === 0;
    const lit = level > 0.002 && t <= level;
    ctx.beginPath();
    ctx.moveTo(x + Math.cos(a) * (major ? r0 - 5 : r0), y + Math.sin(a) * (major ? r0 - 5 : r0));
    ctx.lineTo(x + Math.cos(a) * r1, y + Math.sin(a) * r1);
    ctx.lineWidth = lit ? 3 : 1.5;
    ctx.strokeStyle = lit ? heat(0.2 + t * 0.8) : `rgb(${STEEL.join(" ")} / ${major ? 0.75 : 0.32})`;
    ctx.stroke();
    if (major) {
      ctx.fillStyle = "#a9b4bf";
      ctx.font = '400 13px "Sofia Sans SC", "Segoe UI", sans-serif';
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText(String(+(shown.scale * t).toFixed(1)).replace(".", ","), x + Math.cos(a) * (r0 - 20), y + Math.sin(a) * (r0 - 20));
    }
  }
}

function drawRadar() {
  const { ctx, size: { w, h } } = radar;
  ctx.clearRect(0, 0, w, h);
  const x = w / 2, y = h / 2, R = Math.min(w, h) / 2 - 2;
  if (R < 20) return;
  for (const k of [1 / 3, 2 / 3, 1]) arc(ctx, x, y, R * k, 0, Math.PI * 2, 1, "rgb(143 163 181 / .38)");
  ctx.beginPath();
  for (let i = 0; i < 12; i++) {
    const a = (Math.PI / 6) * i, from = i % 3 ? 0.94 : 0;
    ctx.moveTo(x + Math.cos(a) * R * from, y + Math.sin(a) * R * from);
    ctx.lineTo(x + Math.cos(a) * R, y + Math.sin(a) * R);
  }
  ctx.lineWidth = 1;
  ctx.strokeStyle = "rgb(143 163 181 / .24)";
  ctx.stroke();

  if (scanning) {
    const g = ctx.createConicGradient(sweep, x, y);
    g.addColorStop(0, "rgb(255 180 84 / 0)");
    g.addColorStop(0.78, "rgb(255 180 84 / 0)");
    g.addColorStop(1, "rgb(255 180 84 / .42)");
    ctx.fillStyle = g;
    ctx.beginPath();
    ctx.arc(x, y, R, 0, Math.PI * 2);
    ctx.fill();
  }

  for (const b of blips) {
    const bx = x + Math.cos(b.angle) * R * b.radius, by = y + Math.sin(b.angle) * R * b.radius;
    const color = b.malicious ? "255 122 133" : "255 212 121";
    // Отметка вспыхивает, когда через неё проходит луч.
    const behind = (((sweep - b.angle) % (Math.PI * 2)) + Math.PI * 2) % (Math.PI * 2);
    const flash = scanning ? Math.max(0, 1 - behind / 1.6) : 0;
    ctx.fillStyle = `rgb(${color} / ${0.16 + flash * 0.3})`;
    ctx.beginPath();
    ctx.arc(bx, by, 10 + flash * 5, 0, Math.PI * 2);
    ctx.fill();
    ctx.fillStyle = ctx.strokeStyle = `rgb(${color})`;
    ctx.lineWidth = 2;
    ctx.beginPath();
    if (b.malicious) {
      ctx.moveTo(bx, by - 6);
      ctx.lineTo(bx + 6, by);
      ctx.lineTo(bx, by + 6);
      ctx.lineTo(bx - 6, by);
      ctx.fill();
    } else {
      ctx.arc(bx, by, 4, 0, Math.PI * 2);
      ctx.stroke();
    }
  }
}

function tick(time) {
  frame = 0;
  const dt = Math.min((time - last) / 1000, 0.1);
  last = time;
  const ease = reduced.matches ? 1 : 1 - Math.exp(-dt * 7);
  const peak = Math.max(target.speed, shown.speed) / 1e9;
  const scale = scanning || peak > 0 ? SCALES.find((s) => s >= peak * 1.05) ?? 200 : 1;
  // Во время проверки шкала только растёт, иначе деления прыгали бы туда и обратно.
  shown.scale = scanning ? Math.max(shown.scale, scale) : scale;
  let moving = false;
  for (const k of ["speed", "progress"]) {
    const d = target[k] - shown[k];
    const done = Math.abs(d) < (k === "speed" ? 2e6 : 0.0005);
    shown[k] = done ? target[k] : shown[k] + d * ease;
    moving ||= !done;
  }
  if (scanning && !reduced.matches) {
    sweep += dt * 1.9;
    spin += dt * 3;
    moving = true;
  }
  const level = scanning ? Math.min(shown.speed / 1e9 / shown.scale, 1) : 0;
  const root = document.documentElement.style;
  root.setProperty("--heat", (level > 0 ? 0.12 + level * 0.5 : 0).toFixed(3));
  root.setProperty("--hot", heat(level > 0 ? 0.25 + level * 0.6 : 0));
  showSpeed(shown.speed);
  drawGauge();
  drawRadar();
  if (moving) wake();
}

/** Медленная проверка показывается в МБ/с: «0,00 ГБ/с» выглядело бы так, будто она не идёт. */
function showSpeed(b) {
  const slow = b > 0 && Math.max(b, target.speed) < 1e8;
  $("speed").textContent = slow ? fixed(b / 1e6, b < 1e7 ? 1 : 0) : gbps(b);
  $("unit").textContent = slow ? "МБ/с" : "ГБ/с";
}

/** Кадры рисуются, только пока что-то меняется. В покое интерфейс не нагружает компьютер. */
function wake() {
  // Пока окно скрыто, WebView2 может не выполнить запрошенный кадр. Тогда запрашиваем его заново.
  if (frame && performance.now() - last < 500) return;
  cancelAnimationFrame(frame);
  if (performance.now() - last > 200) last = performance.now();
  frame = requestAnimationFrame(tick);
}

document.addEventListener("visibilitychange", wake);
addEventListener("focus", wake);

/* ── Проверка ───────────────────────────────────────────────────────────── */

function setScanning(on) {
  if (on === scanning) return;
  const hadFocus = document.activeElement?.closest(".scan .actions");
  scanning = on;
  $("actions-idle").hidden = on;
  $("actions-busy").hidden = !on;
  $("stop").disabled = false;
  if (on) {
    walking = true;
    Object.assign(target, { speed: 0, progress: 0 });
    Object.assign(shown, { speed: 0, progress: 0, scale: 1 });
    $("phase").textContent = "Проверка началась";
    $("path").textContent = "";
    $("l-avg").textContent = "Пик, ГБ/с";
  }
  if (hadFocus) (on ? $("stop") : document.querySelector("[data-scan]")).focus();
  renderLegend();
  renderPill();
  wake();
}

/** На других вкладках напоминает, что проверка продолжается. */
function renderPill(text) {
  if (text) $("scan-pill").textContent = text;
  else if (!scanning) $("scan-pill").textContent = "Идёт проверка";
  $("scan-pill").hidden = !scanning || !$("home").hidden;
}

function summary(p) {
  if (p.cancelled) return "Остановлено";
  if (!p.done_files) return p.skipped ? "Все файлы хранятся только в облаке" : "Здесь нет файлов для проверки";
  const threats = p.threats ? `угроз: ${int(p.threats)}` : "угроз нет";
  return `Готово: ${plural(p.done_files, "файл", "файла", "файлов")}, ${threats}`;
}

function onScan(p) {
  if (!p.finished) setScanning(true);
  walking = p.walking;
  const percent = p.found_bytes ? Math.min(p.done_bytes / p.found_bytes, 1) : 1;
  $("s-files").textContent = int(p.done_files);
  $("s-read").textContent = bytes(p.read_bytes);
  $("s-peak").textContent = gbps(p.peak);
  $("s-time").textContent = clock(p.elapsed);

  if (p.finished) {
    setScanning(false);
    target.speed = p.average;
    target.progress = p.cancelled ? percent : 1;
    $("phase").textContent = summary(p);
    if ($("home").hidden) toast(summary(p));
    const notes = [];
    if (p.errors) notes.push(`не удалось открыть: ${int(p.errors)}`);
    if (p.partial) notes.push(`не проверены (больше 1 ГБ): ${int(p.partial)}`);
    if (p.skipped) notes.push(`только в облаке: ${int(p.skipped)}`);
    const text = notes.join(" · ");
    $("path").textContent = text && text[0].toUpperCase() + text.slice(1);
    $("path").removeAttribute("aria-hidden");
    $("gauge").setAttribute("aria-valuenow", Math.round(target.progress * 100));
  } else {
    target.speed = p.speed;
    target.progress = walking ? 0 : percent;
    const progress = walking ? plural(p.done_files, "файл", "файла", "файлов") : `${Math.floor(percent * 100)} %`;
    $("phase").textContent = `Проверено: ${progress}`;
    renderPill(`Проверка: ${progress}`);
    $("path").textContent = p.current;
    // Путь меняется десять раз в секунду, экранный диктор не должен его читать.
    $("path").setAttribute("aria-hidden", "true");
    if (walking) $("gauge").removeAttribute("aria-valuenow");
    else $("gauge").setAttribute("aria-valuenow", Math.floor(percent * 100));
  }
  wake();
}

async function startScan(kind, paths = []) {
  selectTab("home");
  try {
    await invoke("start_scan", { kind, paths });
  } catch (e) {
    toast(String(e));
  }
}

for (const b of document.querySelectorAll("[data-scan]")) {
  b.onclick = () => act(b, () => startScan(b.dataset.scan));
}
$("stop").onclick = () => {
  $("stop").disabled = true;
  invoke("cancel_scan");
};

/* ── Состояние ──────────────────────────────────────────────────────────── */

let state;
let offered = "";

function statusOf(s) {
  const bad = s.threats.length;
  const free = s.feeds.filter((f) => !f.needs_key);
  const oldest = Math.min(...free.map((f) => f.updated ?? 0));
  const loaded = free.some((f) => f.entries > 0);
  if (bad) {
    const known = s.threats.filter((t) => t.severity === "malicious").length;
    const note = known ? `Вредоносных: ${known}, подозрительных: ${bad - known}` : "Проверьте, знаете ли вы эти файлы";
    return ["danger", "threat", `Найдено: ${plural(bad, "угроза", "угрозы", "угроз")}`, note];
  }
  if (!loaded) {
    return s.db_busy
      ? ["warn", "warn", "Загружаем базы", "До конца загрузки работает только эвристика"]
      : ["warn", "warn", "Базы не загружены", "Работает только эвристика. Откройте раздел «Базы»"];
  }
  if (!s.watch_enabled) return ["warn", "warn", "Новые файлы не проверяются", "Угрозы найдёт только ручная проверка"];
  if (!s.watching.length) return ["warn", "warn", "Наблюдение не запустилось", "Выключите его и включите снова"];
  if (Date.now() / 1000 - oldest > 48 * 3600) return ["warn", "warn", "Базы устарели", `Обновлены ${ago(oldest)}`];
  const when = s.last_scan ? `Последняя проверка ${ago(s.last_scan)}` : "Проверок ещё не было";
  return ["ok", "shield", "Наблюдение включено", when];
}

function renderLegend() {
  const n = state?.threats.length;
  $("legend").textContent = n
    ? "Ромб: вредоносный файл, кольцо: подозрительный. Чем ближе к центру, тем опаснее"
    : scanning ? "Пока угроз нет" : state?.last_scan ? "Угроз не найдено" : "Угрозы появятся здесь после проверки";
}

/** Постоянное место отметки на радаре зависит только от самого файла. */
function blip(t) {
  let h = 2166136261;
  for (const c of t.id) h = Math.imul(h ^ c.codePointAt(0), 16777619) >>> 0;
  const malicious = t.severity === "malicious";
  const spread = (h >>> 16) / 65536;
  return { malicious, angle: ((h & 0xffff) / 65536) * Math.PI * 2, radius: malicious ? 0.12 + spread * 0.18 : 0.42 + spread * 0.5 };
}

/** Перерисовывает список, только если он изменился: иначе сбивались бы прокрутка и фокус. */
function renderList(node, items, row, empty) {
  const key = JSON.stringify(items);
  if (node.dataset.key === key) return;
  node.dataset.key = key;
  node.replaceChildren(...items.map(row));
  if (!items.length && empty) node.append(el("li", { className: "empty", textContent: empty }));
}

function row(tone, name, title, lines, buttons = []) {
  const li = el("li", {}, icon(name), el("div", {}, el("strong", { textContent: title, title }), ...lines.map((t) => el("small", { textContent: t }))));
  li.dataset.tone = tone;
  if (buttons.length) li.append(el("div", { className: "row-actions" }, ...buttons));
  return li;
}

async function isolate(ids) {
  const errors = await invoke("quarantine_threats", { ids });
  if (errors.length) toast(errors.slice(0, 4).join("\n"));
}

function threatRow(t) {
  const file = fileName(t.path), bad = t.severity === "malicious";
  return row(bad ? "danger" : "warn", bad ? "threat" : "warn", file, [`${t.name}. ${t.reasons.join(". ")}`, t.path], [
    button("В карантин", () => isolate([t.id]), file),
    button("Это безопасно", async () => {
      const text = `FerrumFlash больше не будет считать «${file}» угрозой. ${bad ? "Этот файл есть в базе вредоносных программ. " : ""}Соглашайтесь, только если знаете, откуда он.`;
      if (await confirmAction("Доверять этому файлу?", text, "Доверять")) await invoke("allow_threat", { id: t.id });
    }, file),
  ]);
}

function vaultRow(i) {
  const file = fileName(i.path);
  return row(i.severity === "malicious" ? "danger" : "warn", "threat", file, [`${i.name}, ${bytes(i.size)}, добавлен ${ago(i.added)}`, i.path], [
    button("Вернуть", async () => {
      const text = `Файл «${file}» вернётся на прежнее место, его снова можно будет запустить.`;
      if (await confirmAction("Вернуть файл?", text, "Вернуть")) await invoke("restore_item", { id: i.id });
    }, file),
    button("Удалить", async () => {
      if (await confirmAction("Удалить навсегда?", `Восстановить «${file}» будет невозможно.`, "Удалить")) await invoke("delete_item", { id: i.id });
    }, file),
  ]);
}

function feedRow(f) {
  if (f.entries) return row("ok", "shield", f.name, [`${plural(f.entries, "запись", "записи", "записей")}, обновлена ${ago(f.updated)}`]);
  return row("warn", "warn", f.name, [f.needs_key && !state.has_key ? "Не подключена: нужен ключ" : "Ещё не загружена"]);
}

function render(s) {
  state = s;
  setScanning(s.scanning);
  const [tone, name, title, note] = statusOf(s);
  // Одинаковый текст не переписываем, чтобы экранный диктор не повторял его.
  if ($("status-title").textContent !== title) $("status-title").textContent = title;
  if ($("status-note").textContent !== note) $("status-note").textContent = note;
  $("status").dataset.tone = tone;
  $("status-icon").setAttribute("href", `#i-${name}`);
  $("watch").setAttribute("aria-checked", String(s.watch_enabled && s.watching.length > 0));

  blips = s.threats.map(blip);
  const order = (t) => (t.severity === "malicious" ? 1000 : 0) + t.score;
  const threats = [...s.threats].sort((a, b) => order(b) - order(a));
  renderList($("threat-list"), threats, threatRow);
  $("vault-all").hidden = threats.filter((t) => t.severity === "malicious").length < 2;
  renderLegend();

  $("vault-count").textContent = s.quarantine.length || "";
  renderList($("vault-list"), s.quarantine, vaultRow, "Карантин пуст");

  $("db-total").textContent = plural(s.db_total, "запись в базах", "записи в базах", "записей в базах");
  delete $("feed-list").dataset.key;
  renderList($("feed-list"), s.feeds, feedRow);
  $("db-update").disabled = s.db_busy;
  $("db-update").textContent = s.db_busy ? "Обновляем…" : "Обновить базы";
  $("db-errors").textContent = s.db_errors.join("\n");
  $("key").placeholder = s.has_key ? "Ключ сохранён" : "Вставьте ключ";
  $("key-clear").hidden = !s.has_key;
  $("version").textContent = `FerrumFlash ${s.version}`;

  $("update-pill").hidden = !s.update;
  if (s.update && offered !== s.update.version && !document.querySelector("dialog[open]")) {
    offered = s.update.version;
    offerUpdate();
  }
  wake();
}

$("watch").onclick = () => act($("watch"), () => invoke("set_watch", { on: $("watch").getAttribute("aria-checked") !== "true" }));
$("vault-all").onclick = () =>
  act($("vault-all"), () => isolate(state.threats.filter((t) => t.severity === "malicious").map((t) => t.id)));
$("db-update").onclick = () => invoke("update_db");
$("key-form").onsubmit = (e) => {
  e.preventDefault();
  if (!$("key").value.trim()) return $("key").focus();
  act(e.submitter ?? $("key-form").querySelector("[type=submit]"), async () => {
    await invoke("set_key", { key: $("key").value });
    $("key").value = "";
  });
};
$("key-clear").onclick = () => act($("key-clear"), () => invoke("set_key", { key: "" }));

/* ── Обновление программы ───────────────────────────────────────────────── */

let installing = false;

function offerUpdate() {
  $("update-title").textContent = `Доступна версия ${state.update.version}`;
  $("update-notes").textContent = state.update.notes || `Сейчас установлена версия ${state.version}.`;
  $("update-error").textContent = "";
  $("update").showModal();
  $("update-now").focus();
}

$("update-pill").onclick = offerUpdate;
$("update-later").onclick = () => $("update").close();
$("update").addEventListener("cancel", (e) => installing && e.preventDefault());
$("update-now").onclick = async () => {
  installing = true;
  $("update-now").disabled = $("update-later").disabled = true;
  $("update-error").textContent = "";
  $("update-progress").value = 0;
  $("update-progress").hidden = false;
  try {
    // При успехе программа закроется и откроется уже новой версией.
    await invoke("install_update");
  } catch (e) {
    $("update-error").textContent = String(e);
    $("update-progress").hidden = true;
    $("update-now").disabled = $("update-later").disabled = false;
    installing = false;
  }
};
$("check-update").onclick = () =>
  act($("check-update"), async () => {
    if (!(await invoke("check_update"))) toast("У вас последняя версия");
    else if (!$("update").open) offerUpdate();
  });

/* ── Разделы и окно ─────────────────────────────────────────────────────── */

const tabs = [...document.querySelectorAll("[role=tab]")];

function selectTab(id) {
  for (const t of tabs) {
    const on = t.getAttribute("aria-controls") === id;
    t.setAttribute("aria-selected", String(on));
    t.tabIndex = on ? 0 : -1;
    $(t.getAttribute("aria-controls")).hidden = !on;
  }
  renderPill();
  wake();
}
for (const [i, t] of tabs.entries()) {
  t.onclick = () => selectTab(t.getAttribute("aria-controls"));
  t.onkeydown = (e) => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
    if (!step) return;
    const next = tabs[(i + step + tabs.length) % tabs.length];
    selectTab(next.getAttribute("aria-controls"));
    next.focus();
  };
}

$("scan-pill").onclick = () => {
  selectTab("home");
  tabs[0].focus();
};
$("win-min").onclick = () => win.minimize();
$("win-max").onclick = () => win.toggleMaximize();
$("win-close").onclick = () => win.close();
addEventListener("contextmenu", (e) => e.target.matches("input") || e.preventDefault());

async function main() {
  await Promise.all([
    listen("state", (e) => render(e.payload)),
    listen("scan", (e) => onScan(e.payload)),
    listen("update-progress", (e) => ($("update-progress").value = e.payload)),
    listen("tauri://drag-enter", () => ($("drop").hidden = scanning)),
    listen("tauri://drag-leave", () => ($("drop").hidden = true)),
    listen("tauri://drag-drop", (e) => {
      $("drop").hidden = true;
      if (scanning) toast("Проверка уже идёт");
      else if (e.payload.paths.length) startScan("paths", e.payload.paths);
    }),
  ]);
  render(await invoke("get_state"));
  // Обновляет подписи вида «5 минут назад».
  setInterval(() => state && render(state), 60000);
  await document.fonts.ready;
  wake();
}
main().catch((e) => toast(String(e)));
