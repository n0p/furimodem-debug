//! fmd-gui - GUI del depurador del módem (GTK4, sin libadwaita).
//!
//! Pestañas: Debug (logger + reset), Vivo (log en vivo), Filtros, Spoof (falseo
//! LPP del módem, ver «lppguard»), IDS, Log.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gtk::prelude::*;
use gtk::{gdk, glib, Box as GBox, Button,
          Entry as GtkEntry, GestureClick, Grid, Label, ListBox, ListBoxRow,
          ScrolledWindow, SearchEntry, Switch, TextMark, TextView,
          ToggleButton};

use adw::prelude::*;
use adw::{ActionRow, Application, ApplicationWindow, ComboRow, HeaderBar, OverlaySplitView,
          PreferencesGroup, PreferencesPage, SpinRow, ViewStack, ViewSwitcherBar};

use furimodem::gnss::{self, Fix};
use furimodem::logcfg;
use furimodem::idslock;
use furimodem::mdlog;
use furimodem::netinfo::{self, Json};
use furimodem::{classify, hex_dump, is_heartbeat, is_useful, label, markup, verbose_group_for,
                VerboseGroup, RepeatTracker,
                markup_line, records, render, MuxzReader, Rendered, Severity};

const APP_ID: &str = "es.n0p.furimodem_debug_rs";
/// Contenedor LXC que tiene el módem. No es `andromeda` (Waydroid, puede
/// estar parado): el stack de MTK vive en `android`.
const CONTAINER: &str = "android";

// ---------------------------------------------------------------- rutas
// Nada fijo a /home/furios: el .deb instala en /usr y los datos del usuario
// van por XDG. Lo que no trae el paquete (blobs del módem) se busca también
// en ~/furimodem-debug.
fn home() -> String {
    std::env::var("HOME").unwrap_or_else(|_| "/home/furios".into())
}

fn conf_path() -> String {
    let base = std::env::var("XDG_CONFIG_HOME").unwrap_or_else(|_| format!("{}/.config", home()));
    format!("{base}/furimodem-debug/filters.json")
}

fn alerts_path() -> String {
    let base = std::env::var("XDG_DATA_HOME").unwrap_or_else(|_| format!("{}/.local/share", home()));
    format!("{base}/furimodem-debug/ids.jsonl")
}

fn out_dir() -> String {
    format!("{}/furimodem-debug/logs", home())
}

/// Datos (`bins`, `filters`): primero los del paquete, si no los de la home.
fn data_dir(sub: &str) -> String {
    let pkg = format!("/usr/share/furimodem-debug/{sub}");
    if Path::new(&pkg).is_dir() {
        return pkg;
    }
    format!("{}/furimodem-debug/{sub}", home())
}

/// Binarios del módem (emdlogger1_new y sus .so): /data/local/tmp del
/// contenedor se vacía en cada reinicio, así que viven en el host.
fn tools_dir() -> String {
    data_dir("bins")
}

fn filters_dir() -> String {
    data_dir("filters")
}

/// Wrapper privilegiado (pkexec): misma ruta en el .deb y en
/// pkg/install-polkit.sh. Sin fallback a la ruta vieja /usr/local/bin/fmd-lxc:
/// la política sólo autoriza este exec.path, así que pkexec con esa copia caía
/// en la acción genérica (contraseña de admin en cada llamada) en vez de ir
/// directo a sudo; install-polkit.sh ya la borra.
const LXC_HELPER: &str = "/usr/libexec/furimodem-debug/fmd-lxc";

fn lxc_helper() -> Option<String> {
    Path::new(LXC_HELPER).exists().then(|| LXC_HELPER.to_string())
}
const CSS: &str = "
textview, textview text { font-family: monospace; font-size: 10pt; }
.hexview, .hexview text { font-family: monospace; font-size: 8pt; }
.dim { opacity: 0.75; }
";

/// Texto de la fila «Fichero de accesos» de la pestaña Log.
const CONF_DESC: &str = "~/.mtk-debug-log-pass (chmod 600): secciones [ssh] y [s3]. \
Si no existe se crea con la plantilla comentada; edítalo y pulsa Probar";

const MAX_LINES: i32 = 3000;
/// Historial de entradas (ya pasadas por nivel y ruido) para reconstruir la
/// vista al cambiar un filtro sin volver a leer el .muxz.
const HISTORY_ROWS: usize = 6000;

/// Jerarquía de la barra lateral de Vivo: grupo → (clave, etiqueta).
/// `_uncat` = trazas sin categoría (la mayoría).
const FILTER_TREE: &[(&str, &[(&str, &str)])] = &[
    ("Localización / privacidad", &[("lpp", "LPP / posicionamiento"), ("auth", "Autenticación / NAS")]),
    ("Movilidad", &[("handover", "Handover"), ("reg", "Registro / attach"), ("nr", "5G NR")]),
    ("Radio", &[("rrc", "RRC / NAS"), ("phy", "PHY / L1"), ("err", "Errores / fallos")]),
    ("Sin clasificar", &[("_uncat", "Todo lo demás (mayoría)")]),
];

// ---------------------------------------------------------------- config
#[derive(Clone)]
struct Cfg {
    rows: Vec<(&'static str, bool, bool)>, // categorías: key, file, screen
    fams: Vec<(&'static str, bool)>,       // familias (sólo pantalla)
    /// 0 = "Útil" (filtro semántico), 1 = "Todo" (sólo ruido de sueño fuera).
    level: u8,
    /// Mostrar las trazas sin categoría (chip «Sin clasificar»).
    uncat: bool,
    /// Módulos (MOD_*) apagados en la barra lateral.
    mods_off: HashSet<String>,
    /// Grupos «muy verboso» que se ven (barra lateral). Por defecto sólo las
    /// medidas de celda; del resto, de la configuración se sigue viendo la
    /// primera vez y cada cambio de valor.
    show: HashSet<VerboseGroup>,
    /// «Log a archivo»: qué se escribe al encender «Logear a archivo».
    log: LogOpts,
    /// Texto del buscador de Vivo, en minúsculas (no se persiste).
    query: String,
}

/// Qué logs arrancan con «Logear a archivo» (los tres por defecto).
#[derive(Clone, Copy, Debug, PartialEq)]
struct LogOpts {
    /// El `.log` de la vista en vivo, con marcas `# pos` al moverse.
    event: bool,
    /// `.gps.csv`: un fix GNSS por línea.
    gps: bool,
    /// `.signal.jsonl`: posición + estado de la red cada `json_secs`.
    json: bool,
    json_secs: u32,
}

impl Default for LogOpts {
    fn default() -> Self {
        LogOpts { event: true, gps: true, json: true, json_secs: 5 }
    }
}

impl LogOpts {
    fn set(&mut self, k: &str, v: &str) {
        match k {
            "log_event" => self.event = v == "1",
            "log_gps" => self.gps = v == "1",
            "log_json" => self.json = v == "1",
            "log_json_secs" => self.json_secs = v.parse().unwrap_or(5).clamp(1, 600),
            _ => {}
        }
    }

    fn save(&self) -> String {
        format!("log_event {}\nlog_gps {}\nlog_json {}\nlog_json_secs {}\n",
                self.event as u8, self.gps as u8, self.json as u8, self.json_secs)
    }

    fn any(&self) -> bool {
        self.event || self.gps || self.json
    }
}

/// Familias visibles por defecto (las ruidosas quedan apagadas).
fn fam_default(name: &str) -> bool {
    !matches!(name, "PHY" | "AT" | "SYS" | "MISC")
}

impl Cfg {
    fn load() -> Self {
        let mut rows: Vec<(&'static str, bool, bool)> = furimodem::CATEGORIES
            .iter()
            .map(|c| (c.key, c.file_default, c.screen_default))
            .collect();
        let mut fams: Vec<(&'static str, bool)> = furimodem::families()
            .into_iter().map(|f| (f, fam_default(f))).collect();
        let mut level = 1u8; // "Todo" por defecto (como la versión Python)
        let mut uncat = true;
        let mut mods_off = HashSet::new();
        let mut log = LogOpts::default();
        let mut show: HashSet<VerboseGroup> =
            VerboseGroup::ALL.into_iter().filter(|g| g.shown_by_default()).collect();
        if let Ok(txt) = fs::read_to_string(conf_path()) {
            for line in txt.lines() {
                let p: Vec<&str> = line.split_whitespace().collect();
                if p.len() == 3 {
                    if let Some(r) = rows.iter_mut().find(|r| r.0 == p[0]) {
                        r.1 = p[1] == "1";
                        r.2 = p[2] == "1";
                    }
                } else if p.len() == 2 && p[0] == "level2" {
                    // `level` (sin 2) era el valor por defecto antiguo (0 = Útil)
                    // guardado sin que el usuario lo tocara: se ignora.
                    level = p[1].parse().unwrap_or(1);
                } else if p.len() == 2 && p[0] == "uncat" {
                    uncat = p[1] == "1";
                } else if p.len() == 2 && p[0] == "modoff" {
                    mods_off.insert(p[1].to_string());
                } else if p.len() == 2 && p[0].starts_with("log_") {
                    log.set(p[0], p[1]);
                } else if p.len() == 2 && p[0].starts_with("show_") {
                    if let Some(g) = VerboseGroup::from_key(&p[0][5..]) {
                        if p[1] == "1" { show.insert(g); } else { show.remove(&g); }
                    }
                } else if p.len() == 2 {
                    if let Some(r) = fams.iter_mut().find(|r| r.0 == p[0]) {
                        r.1 = p[1] == "1";
                    }
                }
            }
        }
        Cfg { rows, fams, level, uncat, mods_off, show, log, query: String::new() }
    }

    fn save(&self) {
        let mut s = String::new();
        for (k, f, sc) in &self.rows {
            s.push_str(&format!("{} {} {}\n", k, *f as u8, *sc as u8));
        }
        for (k, sc) in &self.fams {
            s.push_str(&format!("{} {}\n", k, *sc as u8));
        }
        s.push_str(&format!("level2 {}\n", self.level));
        s.push_str(&format!("uncat {}\n", self.uncat as u8));
        for m in &self.mods_off {
            s.push_str(&format!("modoff {m}\n"));
        }
        s.push_str(&self.log.save());
        for g in VerboseGroup::ALL {
            s.push_str(&format!("show_{} {}\n", g.key(), self.show.contains(&g) as u8));
        }
        let conf = conf_path();
        if let Some(dir) = PathBuf::from(&conf).parent() {
            let _ = fs::create_dir_all(dir);
        }
        let _ = fs::write(&conf, s);
    }

    fn screen_on(&self, key: &str) -> bool {
        self.rows.iter().any(|(k, _, s)| *k == key && *s)
    }

    fn fam_on(&self, fam: &str) -> bool {
        self.fams.iter().any(|(k, on)| *k == fam && *on)
    }

    fn set_screen(&mut self, key: &str, on: bool) {
        if let Some(r) = self.rows.iter_mut().find(|r| r.0 == key) { r.2 = on; }
    }

    fn set_file(&mut self, key: &str, on: bool) {
        if let Some(r) = self.rows.iter_mut().find(|r| r.0 == key) { r.1 = on; }
    }

    /// ¿Están todas las categorías (y «Sin clasificar») en pantalla?
    fn all_screen(&self) -> bool {
        self.uncat && self.rows.iter().all(|r| r.2)
    }
}

/// Filtro de pantalla de la barra lateral y el buscador. Es el mismo al
/// ingerir una traza y al reconstruir la vista desde el historial.
fn visible(c: &Cfg, e: &Entry) -> bool {
    if !e.module.is_empty() && c.mods_off.contains(&e.module) {
        return false;
    }
    // grupos «muy verboso» apagados: de la configuración sólo se quitan las
    // repeticiones (la primera vez y los cambios de valor se ven siempre)
    if let Some(g) = e.group {
        if !c.show.contains(&g) && (g != VerboseGroup::Config || e.repeat) {
            return false;
        }
    }
    // categorías semánticas (chips); sin categoría manda «Sin clasificar»
    if e.cats.is_empty() {
        if !c.uncat {
            return false;
        }
    } else if !e.cats.iter().any(|k| c.screen_on(k)) {
        return false;
    }
    // familia (Tipos): los errores y LPP se ven siempre; las medidas de celda
    // van por su propio interruptor («Muy verboso»), no por el tipo PHY
    if !(e.severity == Severity::Error || e.family == "LPP" || e.group == Some(VerboseGroup::Meas)
        || c.fam_on(e.family))
    {
        return false;
    }
    if !c.query.is_empty() {
        let hay = format!("{} {}", e.name, e.text).to_lowercase();
        if !hay.contains(&c.query) {
            return false;
        }
    }
    true
}

fn rendered(e: &Entry) -> Rendered {
    Rendered {
        id: e.id,
        name: if e.name.is_empty() { None } else { Some(e.name.clone()) },
        family: e.family,
        severity: e.severity,
        text: e.text.clone(),
    }
}

// ---------------------------------------------------------------- estado compartido
#[derive(Default)]
struct Stats {
    seen: AtomicUsize,
    shown: AtomicUsize,
    filtered: AtomicUsize,
    /// Veces que el tailer ha saltado al final por ir >2 MB por detrás.
    skipped: AtomicUsize,
    /// Vivo no está a la vista: no decodificar (salvo con log a archivo).
    paused: AtomicBool,
    /// Registros vistos por módulo (MOD_*), para la lista de filtros.
    mods: Mutex<HashMap<String, u64>>,
}

struct OutLog {
    path: PathBuf,
    f: File,
    bytes: u64,
}

impl OutLog {
    fn write_line(&mut self, s: &str) {
        if self.f.write_all(s.as_bytes()).is_ok() {
            self.bytes += s.len() as u64;
        }
    }
}

// ---------------------------------------------------------------- log geoposicionado
/// Crea un fichero de log sólo legible por el usuario: llevan la posición exacta.
fn open_private(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new().create(true).append(true).mode(0o600).open(path)
}

/// Distancia aproximada en metros entre dos fix (haversine).
fn dist_m(a: &Fix, b: &Fix) -> f64 {
    let r = 6_371_000.0_f64;
    let (la1, la2) = (a.lat.to_radians(), b.lat.to_radians());
    let dla = la2 - la1;
    let dlo = (b.lon - a.lon).to_radians();
    let h = (dla / 2.0).sin().powi(2) + la1.cos() * la2.cos() * (dlo / 2.0).sin().powi(2);
    2.0 * r * h.sqrt().asin()
}

/// ¿Toca otra marca `# pos` en el log de eventos? Al primer fix, al moverse
/// más que la precisión (y al menos 25 m) o cada 60 s.
fn mark_due(prev: Option<&Fix>, f: &Fix) -> bool {
    match prev {
        None => true,
        Some(p) => dist_m(p, f) >= f.accuracy_m.max(25.0) || f.unix - p.unix >= 60.0,
    }
}

// ---------------------------------------------------------------- GNSS compartido
/// Estado de la fuente GNSS que ven el log y la fila «GNSS» (también desde
/// el hilo del JSON).
#[derive(Default)]
struct GnssStats {
    /// Último fix recibido (aunque sea viejo: el JSON lleva su edad).
    last_fix: Mutex<Option<Fix>>,
    /// Fix frescos desde que se encendió.
    fixes: AtomicUsize,
    /// Cuándo se encendió y cuándo llegó el primer fix fresco (para el
    /// tiempo hasta el primer fix).
    started: Mutex<Option<f64>>,
    first_fix: Mutex<Option<f64>>,
    /// Horas de los últimos fix frescos (para fix por segundo).
    recent: Mutex<VecDeque<f64>>,
}

/// Una sola conexión con GeoClue para toda la app: GeoClue da el mismo
/// cliente a todo el proceso, así que si el log y el calentamiento tuvieran
/// cada uno el suyo, el primero en parar apagaría al otro. Se enciende con
/// el primer usuario y se apaga con el último. Sólo en el hilo de GTK.
struct Gnss {
    client: RefCell<Option<gnss::geoclue::Client>>,
    users: Cell<u32>,
    st: Arc<GnssStats>,
    listeners: RefCell<Vec<(u64, Rc<dyn Fn(&Fix)>)>>,
    next_id: Cell<u64>,
    error: RefCell<Option<String>>,
}

impl Gnss {
    fn new() -> Rc<Gnss> {
        Rc::new(Gnss {
            client: RefCell::new(None),
            users: Cell::new(0),
            st: Arc::new(GnssStats::default()),
            listeners: RefCell::new(Vec::new()),
            next_id: Cell::new(1),
            error: RefCell::new(None),
        })
    }

    fn active(&self) -> bool {
        self.client.borrow().is_some()
    }

    /// Un usuario más; arranca GeoClue si es el primero.
    fn acquire(self: &Rc<Self>) -> Result<(), String> {
        self.users.set(self.users.get() + 1);
        if self.client.borrow().is_some() {
            return Ok(());
        }
        let weak = Rc::downgrade(self);
        let st = self.st.clone();
        let now = gnss::now_unix();
        *st.started.lock().unwrap() = Some(now);
        *st.first_fix.lock().unwrap() = None;
        st.fixes.store(0, Ordering::Relaxed);
        st.recent.lock().unwrap().clear();
        match gnss::geoclue::Client::start("furimodem-debug", move |f: Fix| {
            let ahora = gnss::now_unix();
            if f.is_fresh(ahora) {
                st.fixes.fetch_add(1, Ordering::Relaxed);
                let mut ff = st.first_fix.lock().unwrap();
                if ff.is_none() {
                    *ff = Some(ahora);
                }
                let mut r = st.recent.lock().unwrap();
                r.push_back(ahora);
                while r.front().is_some_and(|t| ahora - t > 10.0) {
                    r.pop_front();
                }
            }
            *st.last_fix.lock().unwrap() = Some(f.clone());
            if let Some(g) = weak.upgrade() {
                // copia de la lista: un oyente puede darse de baja al llamarle
                let ls: Vec<Rc<dyn Fn(&Fix)>> = g.listeners.borrow().iter().map(|(_, l)| l.clone()).collect();
                for l in ls {
                    l(&f);
                }
            }
        }) {
            Ok(c) => {
                *self.client.borrow_mut() = Some(c);
                *self.error.borrow_mut() = None;
                Ok(())
            }
            Err(e) => {
                self.users.set(self.users.get() - 1);
                *self.error.borrow_mut() = Some(e.clone());
                Err(e)
            }
        }
    }

    /// Un usuario menos; con el último se para GeoClue (y el GNSS).
    fn release(&self) {
        let n = self.users.get().saturating_sub(1);
        self.users.set(n);
        if n == 0 {
            *self.client.borrow_mut() = None;
            *self.st.started.lock().unwrap() = None;
        }
    }

    fn listen(&self, l: Rc<dyn Fn(&Fix)>) -> u64 {
        let id = self.next_id.get();
        self.next_id.set(id + 1);
        self.listeners.borrow_mut().push((id, l));
        id
    }

    fn unlisten(&self, id: u64) {
        self.listeners.borrow_mut().retain(|(i, _)| *i != id);
    }
}

/// "45 s", "3 min", "2 h", "3 d".
fn human_age(s: f64) -> String {
    match s {
        s if s < 90.0 => format!("{s:.0} s"),
        s if s < 5400.0 => format!("{:.0} min", s / 60.0),
        s if s < 172_800.0 => format!("{:.0} h", s / 3600.0),
        s => format!("{:.0} d", s / 86400.0),
    }
}

/// Calidad del fix para la fila «GNSS» (lo que da GeoClue: origen, error
/// horizontal, altitud, velocidad). Los satélites no se enseñan: ningún
/// servicio del sistema los da (ver README).
fn gnss_quality(g: &Gnss, now: f64) -> String {
    if !g.active() {
        return match g.error.borrow().as_ref() {
            Some(e) => format!("apagado · {e}"),
            None => "apagado · enciéndelo un par de minutos antes de grabar para tener precisión".into(),
        };
    }
    let st = &g.st;
    let started = st.started.lock().unwrap().unwrap_or(now);
    let last = st.last_fix.lock().unwrap().clone();
    let first = *st.first_fix.lock().unwrap();
    let rate = st.recent.lock().unwrap().iter().filter(|t| now - **t <= 10.0).count() as f64 / 10.0;
    match (last, first) {
        (Some(f), Some(t1)) if f.is_fresh(now) => {
            let mut t = format!(
                "pos {} · error ±{:.0} m · {:.1} pos/s · último hace {:.0} s",
                if f.is_gnss() { "GNSS" } else { "de red" }, f.accuracy_m, rate, f.age(now));
            if let Some(a) = f.alt_m {
                t.push_str(&format!(" · alt {a:.0} m"));
            }
            if let Some(v) = f.speed_mps {
                t.push_str(&format!(" · {:.1} km/h", v * 3.6));
            }
            t.push_str(&format!("\nprimera pos en {}", human_age(t1 - started)));
            t
        }
        (last, _) => {
            let mut t = format!("buscando satélites… {} (el primer fix tarda de 1 a 3 min)",
                                human_age(now - started));
            if let Some(f) = last {
                t.push_str(&format!("\núltimo fix conocido de hace {} (±{:.0} m), no vale como actual",
                                    human_age(f.age(now)), f.accuracy_m));
            }
            t
        }
    }
}

/// Contadores de los logs GPS y JSON (los lee la fila de estado).
#[derive(Default)]
struct GeoStats {
    /// Líneas escritas en el log GPS.
    fixes: AtomicUsize,
    samples: AtomicUsize,
    net_errors: AtomicUsize,
    last_error: Mutex<String>,
}

/// Los logs GPS y JSON en marcha. Al soltarlo se da de baja del GNSS
/// compartido y para el hilo del JSON (que cierra su fichero).
struct GeoLog {
    gnss: Rc<Gnss>,
    listener: Option<u64>,
    uses_gnss: bool,
    stop: Arc<AtomicBool>,
    stats: Arc<GeoStats>,
    files: Vec<PathBuf>,
}

impl Drop for GeoLog {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(id) = self.listener.take() {
            self.gnss.unlisten(id);
        }
        if self.uses_gnss {
            self.gnss.release();
        }
    }
}

impl GeoLog {
    /// Arranca lo que pidan `opts` con el nombre base `base` (sin extensión).
    /// El GPS y las marcas del log de eventos salen del GNSS compartido
    /// (GeoClue, servicio del sistema, no el contenedor android); el JSON
    /// consulta la red por AT de sólo lectura (oFono) cada `json_secs`.
    /// Devuelve también los avisos de lo que no se pudo arrancar.
    fn start(base: &str, opts: LogOpts, out: Arc<Mutex<Option<OutLog>>>,
             gnss_hub: Rc<Gnss>) -> (GeoLog, Vec<String>) {
        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(GeoStats::default());
        let mut files = Vec::new();
        let mut avisos = Vec::new();

        let gps: Option<File> = if opts.gps {
            let p = PathBuf::from(format!("{base}.gps.csv"));
            match open_private(&p).and_then(|mut f| writeln!(f, "{}", gnss::CSV_HEADER).map(|_| f)) {
                Ok(f) => {
                    files.push(p);
                    Some(f)
                }
                Err(e) => {
                    avisos.push(format!("GPS: {e}"));
                    None
                }
            }
        } else {
            None
        };

        let mut uses_gnss = false;
        let mut listener = None;
        if opts.gps || opts.json || opts.event {
            match gnss_hub.acquire() {
                Ok(()) => {
                    uses_gnss = true;
                    let gps = RefCell::new(gps);
                    let marca: RefCell<Option<Fix>> = RefCell::new(None);
                    let (st, marcas) = (stats.clone(), opts.event);
                    listener = Some(gnss_hub.listen(Rc::new(move |f: &Fix| {
                        // GeoClue repite primero el último fix conocido (viejo)
                        if !f.is_fresh(gnss::now_unix()) {
                            return;
                        }
                        if let Some(g) = gps.borrow_mut().as_mut() {
                            if writeln!(g, "{}", f.csv_line()).is_ok() {
                                st.fixes.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        if marcas && mark_due(marca.borrow().as_ref(), f) {
                            if let Ok(mut o) = out.lock() {
                                if let Some(o) = o.as_mut() {
                                    o.write_line(&format!("{} {}\n", f.event_mark(), gnss::iso_utc(f.unix)));
                                }
                            }
                            *marca.borrow_mut() = Some(f.clone());
                        }
                    })));
                }
                Err(e) => avisos.push(format!("GNSS: {e}")),
            }
        }

        if opts.json {
            let p = PathBuf::from(format!("{base}.signal.jsonl"));
            match open_private(&p) {
                Ok(f) => {
                    files.push(p);
                    let (stop2, st, gst, secs) =
                        (stop.clone(), stats.clone(), gnss_hub.st.clone(), opts.json_secs.max(1));
                    std::thread::spawn(move || json_sampler(f, secs, stop2, st, gst));
                }
                Err(e) => avisos.push(format!("JSON: {e}")),
            }
        }
        (GeoLog { gnss: gnss_hub, listener, uses_gnss, stop, stats, files }, avisos)
    }
}

/// Hilo del log JSON de señal: una línea por muestra con la hora (UTC), el
/// último fix y su edad, y el estado de la red (AT de sólo lectura por
/// oFono). Si `AT+ECELL` sale vacío dos veces seguidas pide al módem que
/// mida (`AT+ECELLMEAS=1`) y al parar lo deja como estaba.
fn json_sampler(mut f: File, secs: u32, stop: Arc<AtomicBool>, st: Arc<GeoStats>,
                gst: Arc<GnssStats>) {
    use gtk::gio;
    let conn = gio::bus_get_sync(gio::BusType::System, None::<&gio::Cancellable>).ok();
    let mut modem: Option<String> = None;
    let (mut vacias, mut medida_activada) = (0u32, false);
    while !stop.load(Ordering::Relaxed) {
        let t0 = gnss::now_unix();
        let mut j = Json::obj();
        j.str("time", Some(&gnss::iso_utc(t0)));
        match gst.last_fix.lock().ok().and_then(|l| l.clone()) {
            Some(fix) => j.raw("position", &fix.to_json(Some(fix.age(t0)))),
            None => j.raw("position", "null"),
        }
        let red = match conn.as_ref() {
            None => Err("sin bus de sistema".to_string()),
            Some(c) => {
                if modem.is_none() {
                    modem = netinfo::ofono::modem(c).ok();
                }
                match modem.as_deref() {
                    None => Err("oFono sin módem con interfaz AT".to_string()),
                    Some(m) => netinfo::ofono::sample(c, m).inspect(|s| {
                        vacias = if s.cells.is_empty() { vacias + 1 } else { 0 };
                        if vacias == 2 && !medida_activada
                            && netinfo::ofono::at(c, m, "AT+ECELLMEAS=1").is_ok()
                        {
                            medida_activada = true;
                        }
                    }),
                }
            }
        };
        match red {
            Ok(s) => j.raw("network", &s.to_json()),
            Err(e) => {
                st.net_errors.fetch_add(1, Ordering::Relaxed);
                if let Ok(mut l) = st.last_error.lock() {
                    l.clone_from(&e);
                }
                modem = None; // a la siguiente se vuelve a buscar
                j.str("network_error", Some(&e));
            }
        }
        if writeln!(f, "{}", j.end()).and_then(|_| f.flush()).is_ok() {
            st.samples.fetch_add(1, Ordering::Relaxed);
        }
        // espera hasta la siguiente muestra, mirando si hay que parar
        while !stop.load(Ordering::Relaxed) && gnss::now_unix() - t0 < secs as f64 {
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    if medida_activada {
        if let (Some(c), Some(m)) = (conn.as_ref(), modem.as_deref()) {
            let _ = netinfo::ofono::at(c, m, "AT+ECELLMEAS=0");
        }
    }
}

/// Texto de la fila de «Logear a archivo» mientras escribe.
fn geolog_status(out: &Option<OutLog>, g: &GeoLog, opts: LogOpts) -> String {
    let mut partes = Vec::new();
    if let Some(o) = out {
        partes.push(format!("eventos {} KB", o.bytes / 1024));
    }
    let st = &g.stats;
    if opts.gps {
        partes.push(match st.fixes.load(Ordering::Relaxed) {
            0 => "GPS: esperando pos (mira la fila GNSS)".to_string(),
            n => format!("GPS {n} pos"),
        });
    }
    if opts.json {
        let mut t = format!("JSON {} muestras", st.samples.load(Ordering::Relaxed));
        let errs = st.net_errors.load(Ordering::Relaxed);
        if errs > 0 {
            let e = st.last_error.lock().map(|e| e.clone()).unwrap_or_default();
            t.push_str(&format!(" ({errs} sin red: {e})"));
        }
        partes.push(t);
    }
    partes.join(" · ")
}

/// Datos completos de una línea mostrada (para el diálogo de detalle).
#[derive(Clone)]
struct Entry {
    stamp: String,
    name: String,
    id: Option<u32>,
    family: &'static str,
    severity: Severity,
    text: String,
    payload: Vec<u8>,
    len: usize,
    offset: usize,
    count: u32,
    /// Módulo (MOD_*) y categorías semánticas, para los filtros.
    module: String,
    cats: Vec<&'static str>,
    /// Grupo «muy verboso» y, si es de configuración, si repite un valor
    /// ya visto (se calcula siempre, para que el interruptor valga también
    /// hacia atrás al reconstruir la vista).
    group: Option<VerboseGroup>,
    repeat: bool,
}

enum Msg {
    Line(Box<Entry>, String),
    Bump(u32),
}

// ---------------------------------------------------------------- utilidades del logger
fn lxc_sh(cmd: &str) -> String {
    // Sin -P: como root el path por defecto ya es /var/lib/lxc, y la regla de
    // sudoers NOPASSWD coincide con `lxc-attach -n android -- *` tal cual.
    let sudo = || {
        Command::new("sudo")
            .args(["lxc-attach", "-n", CONTAINER, "--", "sh", "-c", cmd])
            .output()
    };
    // pkexec necesita un agente polkit en la sesion grafica; sin DBus de
    // sesion (SSH) no puede pedir autorizacion y se cae a sudo.
    let helper = lxc_helper().filter(|_| std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some());
    let out = if let Some(h) = helper {
        match Command::new("pkexec").arg(&h).arg(cmd).output() {
            Ok(o) if o.status.success() => Ok(o),
            _ => sudo(),
        }
    } else {
        sudo()
    };
    // Se devuelve stdout tal cual, también con salida != 0: `pidof` sin
    // proceso sale con 1 y vacío, y eso tiene que ser "" (no un "error: ")
    // para que logger_pid() no crea que el logger ya está activo.
    match out {
        Ok(o) => {
            if !o.status.success() {
                let e = String::from_utf8_lossy(&o.stderr);
                if let Some(l) = e.lines().find(|l| !l.trim().is_empty()) {
                    eprintln!("lxc[{cmd}]: {}", l.trim());
                }
            }
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        }
        Err(e) => format!("error: {e}"),
    }
}

fn lxc_put(dest: &str, data: &[u8]) -> bool {
    let cmd = format!("cat > {dest}");
    let run = |mut c: Command| -> bool {
        let child = c.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
        match child {
            Ok(mut ch) => {
                if let Some(si) = ch.stdin.as_mut() {
                    let _ = si.write_all(data);
                }
                ch.wait().map(|st| st.success()).unwrap_or(false)
            }
            Err(_) => false,
        }
    };
    let sudo = || {
        let mut c = Command::new("sudo");
        c.args(["lxc-attach", "-n", CONTAINER, "--", "sh", "-c", &cmd]);
        c
    };
    // Mismo criterio que lxc_sh: pkexec si hay sesión; si no autoriza, sudo.
    let helper = lxc_helper().filter(|_| std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some());
    if let Some(h) = helper {
        let mut c = Command::new("pkexec");
        c.arg(&h).arg(&cmd);
        if run(c) {
            return true;
        }
    }
    run(sudo())
}

/// Prepara el contenedor. Todo lo posible en UNA invocacion privilegiada:
/// cada pkexec abre un dialogo, y encadenar seis significaba seis prompts.
fn ensure_device_env() -> String {
    let mut log = String::new();
    let mut faltan: Vec<&str> = Vec::new();
    for f in ["emdlogger1_new", "libmdloggerrecycle.so", "libccci_util_sys.so"] {
        if !Path::new(&format!("/android/data/local/tmp/{f}")).exists() {
            faltan.push(f);
        }
    }
    let tools = tools_dir();
    for f in faltan {
        match fs::read(format!("{tools}/{f}")) {
            Ok(d) => { lxc_put(&format!("/data/local/tmp/{f}"), &d);
                       log.push_str(&format!("instalado {f}; ")); }
            Err(_) => log.push_str(&format!("falta {tools}/{f}; ")),
        }
    }
    let r = lxc_sh("mkdir -p /data/local/tmp /data/mdlog /data/debuglogger/mdlog1_config; \
        chmod 777 /data/local/tmp; chmod 755 /data/local/tmp/emdlogger1_new 2>/dev/null; \
        cd /dev; for s in \"ccci_md_log_ctrl 2\" \"ttyC0 3\" \"ttyC1 7\" \"ccci_ccb_dhl 151\" \
        \"ccci_ccb_md_monitor 152\" \"ccci_ccb_meta 153\" \"ccci_ccb_ctrl 154\" \"ccci_raw_dhl 155\"; \
        do set -- $s; [ -e $1 ] || mknod $1 c 235 $2; done; ls /dev/ccci_ccb_dhl 2>/dev/null");
    if r.trim().is_empty() || r.starts_with("error:") { log.push_str("nodos CCCI FALLO; "); }
    log
}

/// Envía un comando al socket de control del logger (abstracto, visible desde
/// el host). Sustituye a mdl_cli2/mdl_hold, que no existen en esta imagen.
fn mdl_cmd(cmd: &str) -> String {
    mdlog::cmd(cmd)
}

fn install_filter(src: &str) -> bool {
    match fs::read(src) {
        Ok(d) => {
            if !lxc_put("/data/mdlog/catcher_filter_1_unlwctg_n.bin", &d) {
                return false;
            }
            lxc_sh("echo /data/mdlog/catcher_filter_1_unlwctg_n.bin > /data/debuglogger/mdlog1_config/filter_config");
            true
        }
        Err(_) => false,
    }
}

fn logger_pid() -> String {
    lxc_sh("pidof emdlogger1_new")
}

/// Parada limpia: primero `stop` por el socket del propio emdlogger (así cierra
/// el .muxz), y sólo después se matan los procesos. Nunca SIGKILL antes de
/// `stop`: el logger cierra /dev/ccci_ccb_dhl con el canal a medias y el módem
/// se queda sin responder a los AT.
fn logger_stop() -> String {
    let pid = logger_pid();
    if pid.is_empty() {
        return "logger ya estaba parado".to_string();
    }
    let reply = mdl_cmd("stop");
    std::thread::sleep(Duration::from_millis(2500));
    // El `stop` cierra el fichero (pasa de .muxz.tmp a .muxz).
    lxc_sh(mdlog::KILL_CMD);
    let quedan = logger_pid();
    let estado = if quedan.is_empty() { "parado" } else { "SIGUE VIVO" };
    format!("stop→{} / {}", reply.replace('\n', " "), estado)
}

fn logger_start(preset_idx: u32) -> String {
    let ya = logger_pid();
    if !ya.is_empty() {
        // Proceso vivo pero parado (alguien mandó `stop` sin matarlo): rearrancar.
        if mdlog::recording() {
            return format!("logger ya activo (pid={ya})");
        }
        return match mdlog::start() {
            Ok(_) => format!("logger ya activo (pid={ya}), grabación reanudada"),
            Err(e) => format!("logger activo (pid={ya}) pero {e}"),
        };
    }
    let preset = ["moderate.bin", "lpp_only.bin", "all_on.bin"]
        .get(preset_idx as usize).copied().unwrap_or("moderate.bin");
    let env = ensure_device_env();
    let okf = install_filter(&format!("{}/{preset}", filters_dir()));
    // el teléfono se llena (2 GB en 18 sesiones): quedan las 2 últimas + esta
    let (podadas, libres) = mdlog::prune(2, &lxc_sh);
    lxc_sh(&mdlog::launch_cmd(86400));
    std::thread::sleep(Duration::from_secs(3));
    let sp = mdl_cmd("set_storage_path,/data/mdlog");
    // Graba hasta `stop`: no hace falta sujetar el socket (ni mdl_hold).
    let st = mdlog::start();
    std::thread::sleep(Duration::from_secs(2));
    let pid = logger_pid();
    if pid.is_empty() {
        format!("logger FALLO ({env}{sp})")
    } else {
        format!("logger activo pid={pid} filtro={preset}{}{}{}",
                if okf { "" } else { " (filtro FALLO)" },
                match st { Ok(_) => String::new(), Err(e) => format!(" ({e})") },
                if podadas > 0 { format!(" · {podadas} sesiones viejas borradas ({})", mdlog::human(libres)) } else { String::new() })
    }
}

fn unescape_busctl(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('r') => out.push('\r'),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(o) => out.push(o),
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Comando AT por el canal de oFono (con timeout: el módem puede quedarse mudo).
fn at_to(cmd: &str, secs: &str) -> String {
    let out = Command::new("timeout")
        .args([secs, "busctl", "call", "org.ofono", "/ril_0",
               "org.ofono.FuriLabs.AT", "SendCommand", "s", cmd])
        .output();
    match out {
        Ok(o) => {
            let raw = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let inner = raw.strip_prefix("s \"").and_then(|r| r.strip_suffix('"'))
                .unwrap_or(&raw).to_string();
            let txt = unescape_busctl(&inner).trim().to_string();
            if txt.is_empty() { "(sin respuesta)".to_string() } else { txt }
        }
        Err(e) => format!("error: {e}"),
    }
}

fn at(cmd: &str) -> String {
    at_to(cmd, "25")
}

fn cereg_stat() -> Option<u8> {
    let r = at("AT+CEREG?");
    let i = r.find("+CEREG:")?;
    let parts: Vec<&str> = r[i + 7..].split(',').collect();
    parts.get(1)?.trim().parse().ok()
}

/// Ciclo de reset: parada limpia del logger, CFUN=0/1, selección automática de
/// red si no se registra solo y, si se pide, logger otra vez. No fuerza ninguna
/// PLMN: vale para cualquier red.
/// Va mandando el progreso a la etiqueta de estado.
fn reset_modem(preset_idx: u32, restart_logger: bool, tx: &Sender<String>) -> String {
    let paso = |m: String| { let _ = tx.send(m); };
    paso("reset 1/5 · parando el logger (stop por socket)".into());
    let st = logger_stop();
    paso(format!("reset 2/5 · AT+CFUN=0 · {st}"));
    let r0 = at_to("AT+CFUN=0", "12").replace("\r\n", " ");
    paso(format!("reset 2/5 · AT+CFUN=0 → {r0}"));
    std::thread::sleep(Duration::from_secs(6));
    paso("reset 3/5 · AT+CFUN=1 (el módem tarda ~20 s)".into());
    let r1 = at_to("AT+CFUN=1", "12").replace("\r\n", " ");
    std::thread::sleep(Duration::from_secs(20));
    let mut stat = cereg_stat();
    paso(format!("reset 3/5 · CFUN=1 → {r1} · CEREG={stat:?}"));
    // 1 = registrado en casa, 5 = registrado en roaming: las dos valen
    if !matches!(stat, Some(1) | Some(5)) {
        paso("reset 4/5 · selección automática (AT+COPS=0)".into());
        at_to("AT+COPS=0", "10");
        std::thread::sleep(Duration::from_secs(10));
        stat = cereg_stat();
    }
    // justo después del ciclo CFUN el primer AT puede expirar: se reintenta
    let mut cgmi = at("AT+CGMI").replace("\r\n", " ");
    if !cgmi.contains("MTK1") {
        std::thread::sleep(Duration::from_secs(3));
        cgmi = at("AT+CGMI").replace("\r\n", " ");
    }
    let vivo = cgmi.contains("MTK1");
    let mut out = format!(
        "reset hecho\n· módem: {}\n· CEREG stat={:?} ({})\n",
        if vivo { "responde (MTK1)" } else { &cgmi }, stat,
        match stat { Some(1) => "registrado", Some(5) => "registrado en roaming", Some(2) => "buscando red", Some(3) => "registro denegado", Some(0) | None => "sin red", _ => "estado raro" });
    if restart_logger && vivo {
        let ls = logger_start(preset_idx);
        out.push_str(&format!("· logger: {ls}"));
    } else if restart_logger {
        out.push_str("· logger: no se reanuda (el módem no responde)");
    } else {
        out.push_str("· logger: parado (modo debug apagado)");
    }
    out
}

// ---------------------------------------------------------------- reloj
struct LocalClock {
    anchor_local: u64, // segundos desde medianoche local en el ancla
    anchor_unix: u64,
}

impl LocalClock {
    fn new() -> Self {
        let hms = Command::new("date").arg("+%H:%M:%S").output().ok()
            .and_then(|o| String::from_utf8(o.stdout).ok()).unwrap_or_default();
        let mut it = hms.trim().split(':').filter_map(|x| x.parse::<u64>().ok());
        let secs = it.next().unwrap_or(0) * 3600 + it.next().unwrap_or(0) * 60 + it.next().unwrap_or(0);
        let unix = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs()).unwrap_or(0);
        LocalClock { anchor_local: secs, anchor_unix: unix }
    }

    fn secs(&self) -> u64 {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs()).unwrap_or(0);
        (self.anchor_local + now.saturating_sub(self.anchor_unix)) % 86400
    }

    /// `hh:mm` para la vista en vivo.
    fn stamp(&self) -> String {
        let t = self.secs();
        format!("{:02}:{:02}", t / 3600, (t / 60) % 60)
    }

    /// `hh:mm:ss` para el fichero de log.
    fn stamp_full(&self) -> String {
        let t = self.secs();
        format!("{:02}:{:02}:{:02}", t / 3600, (t / 60) % 60, t % 60)
    }
}

// ---------------------------------------------------------------- tailer
struct Tailer {
    stop: Arc<Mutex<bool>>,
}

impl Tailer {
    fn start(tx: Sender<Msg>, cfg: Arc<Mutex<Cfg>>, out: Arc<Mutex<Option<OutLog>>>,
             stats: Arc<Stats>, hist: Arc<Mutex<VecDeque<Entry>>>) -> Self {
        let stop = Arc::new(Mutex::new(false));
        let st = stop.clone();
        let clk = LocalClock::new();
        std::thread::spawn(move || {
            let mut cur: Option<PathBuf> = None;
            let mut reader: Option<MuxzReader> = None;
            let mut idle = 0u32;
            // colapso de repeticiones consecutivas idénticas
            let mut last_key: Option<(String, String)> = None;
            let mut count: u32 = 0;
            // categorías por trace id (el nombre es fijo): sin regex por registro
            let mut cat_cache: HashMap<u32, Vec<&'static str>> = HashMap::new();
            let mut grp_cache: HashMap<u32, Option<VerboseGroup>> = HashMap::new();
            // repeticiones de consultas de configuración (por sesión del logger)
            let mut repeats = RepeatTracker::default();
            while !*st.lock().unwrap() {
                // Con Vivo fuera de la vista no merece la pena decodificar
                // miles de registros/s (batería); al volver, el salto de
                // >2 MB pone al día. Con log a archivo activo se sigue.
                if stats.paused.load(Ordering::Relaxed)
                    && out.lock().map(|g| g.is_none()).unwrap_or(true)
                {
                    std::thread::sleep(Duration::from_millis(500));
                    continue;
                }
                idle += 1;
                // cada ~7 s mira si el logger ha empezado otro MDLog1_*
                let cambiar = cur.is_none() || reader.is_none()
                    || (idle % 10 == 0 && newest_log().as_ref() != cur.as_ref());
                if cambiar {
                    idle = 1;
                    if let Some(p) = newest_log() {
                        cur = Some(p.clone());
                        if let Some(mut r) = MuxzReader::open(p.to_str().unwrap_or("")) {
                            r.drain(); // empezar en el final
                            reader = Some(r);
                            repeats.clear();
                        }
                    }
                }
                let mut advanced = false;
                if let Some(r) = reader.as_mut() {
                    // si vamos >2 MB por detrás del fichero, saltar al final en
                    // vez de acumular retraso (la vista nunca lo recuperaría)
                    if let Some(p) = cur.as_ref() {
                        if let Ok(md) = fs::metadata(p) {
                            if md.len().saturating_sub(r.position()) > 2 * 1024 * 1024 {
                                r.drain();
                                stats.skipped.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    while let Some(block) = r.next_block() {
                        for rec in records(&block) {
                            if rec.text.is_empty() && rec.id.is_none() {
                                continue;
                            }
                            stats.seen.fetch_add(1, Ordering::Relaxed);
                            // módulo de la traza: alimenta la lista de Filtros y
                            // permite apagar módulos enteros (SBP, ERRC_MOB…)
                            let modname = rec.id
                                .and_then(furimodem::decode::mod_db::module)
                                .unwrap_or("");
                            if !modname.is_empty() {
                                if let Ok(mut m) = stats.mods.lock() {
                                    *m.entry(modname.to_string()).or_insert(0) += 1;
                                }
                            }
                            let rr = render(&rec);
                            let name = rr.name.clone().unwrap_or_default();
                            // "Útil": filtro semántico de siempre. "Todo": sólo
                            // fuera los latidos sin argumentos; sueño, SBP y
                            // medidas los deciden los interruptores «Muy verboso».
                            let level = cfg.lock().map(|c| c.level).unwrap_or(0);
                            let pasa = if level == 0 {
                                is_useful(rr.family, rr.severity, &name, &rr.text)
                            } else {
                                !is_heartbeat(&name, &rr.text)
                            };
                            if !pasa {
                                stats.filtered.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            let cats: Vec<&'static str> = match rec.id {
                                Some(id) => cat_cache.entry(id).or_insert_with(|| classify(&name)).clone(),
                                None => classify(&rr.text),
                            };
                            let group = match rec.id {
                                Some(id) => *grp_cache.entry(id)
                                    .or_insert_with(|| verbose_group_for(&name, rr.family)),
                                None => verbose_group_for(&name, rr.family),
                            };
                            let repeat = group == Some(VerboseGroup::Config)
                                && repeats.is_repeat(&name, &rr.text);
                            let stamp = clk.stamp();
                            let e = Entry {
                                stamp: stamp.clone(),
                                name: name.clone(),
                                id: rr.id,
                                family: rr.family,
                                severity: rr.severity,
                                text: rr.text.clone(),
                                payload: rec.payload.clone(),
                                len: rec.length,
                                offset: rec.offset,
                                count: 1,
                                module: modname.to_string(),
                                cats,
                                group,
                                repeat,
                            };
                            // historial de todo lo que pasa el nivel: la vista se
                            // reconstruye de aquí al tocar un filtro
                            if let Ok(mut h) = hist.lock() {
                                h.push_back(e.clone());
                                while h.len() > HISTORY_ROWS {
                                    h.pop_front();
                                }
                            }
                            if !cfg.lock().map(|c| visible(&c, &e)).unwrap_or(true) {
                                stats.filtered.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            let key = (name.clone(), rr.text.clone());
                            // fichero
                            if let Ok(mut g) = out.lock() {
                                if let Some(o) = g.as_mut() {
                                    let linea = format!("{} {:<4} {:<40} {}\n", clk.stamp_full(),
                                                        rr.family, name, rr.text);
                                    o.write_line(&linea);
                                }
                            }
                            if last_key.as_ref() == Some(&key) && count > 0 {
                                count += 1;
                                if tx.send(Msg::Bump(count)).is_err() {
                                    return;
                                }
                                continue;
                            }
                            count = 1;
                            last_key = Some(key);
                            stats.shown.fetch_add(1, Ordering::Relaxed);
                            let markup = markup_line(&rr, &stamp, 1, 160);
                            if tx.send(Msg::Line(Box::new(e), markup)).is_err() {
                                return;
                            }
                        }
                        advanced = true;
                    }
                }
                if !advanced {
                    std::thread::sleep(Duration::from_millis(700));
                }
            }
        });
        Tailer { stop }
    }
}

impl Drop for Tailer {
    fn drop(&mut self) {
        if let Ok(mut s) = self.stop.lock() {
            *s = true;
        }
    }
}

fn newest_log() -> Option<PathBuf> {
    mdlog::newest_log()
}

// ---------------------------------------------------------------- captura
fn try_shot(win: &gtk::Window, path: &str) -> bool {
    let w = win.width();
    let h = win.height();
    let p = gtk::WidgetPaintable::new(Some(win));
    let snap = gtk::Snapshot::new();
    p.snapshot(&snap, w as f64, h as f64);
    let node = match snap.to_node() {
        Some(n) => n,
        None => return false,
    };
    let surface = match win.surface() {
        Some(s) => s,
        None => return false,
    };
    let r = gtk::gsk::CairoRenderer::new();
    let _ = r.realize(Some(&surface));
    let rect = gtk::graphene::Rect::new(0.0, 0.0, w as f32, h as f32);
    let tex = r.render_texture(&node, Some(&rect));
    let ok = tex.save_to_png(path).is_ok();
    r.unrealize();
    if ok {
        println!("screenshot: {path} {w}x{h}");
    }
    ok
}

/// Captura con reintentos: al insertar líneas el layout puede estar a medias.
fn shot_main(win: &ApplicationWindow, path: &str, tries: u32) {
    if try_shot(win.upcast_ref::<gtk::Window>(), path) {
        if let Some(app) = win.application() {
            app.quit();
        }
        return;
    }
    if tries > 0 {
        let w = win.clone();
        let p = path.to_string();
        glib::timeout_add_local(Duration::from_millis(250), move || {
            shot_main(&w, &p, tries - 1);
            glib::ControlFlow::Break
        });
    } else {
        println!("screenshot FALLO {path}");
        if let Some(app) = win.application() {
            app.quit();
        }
    }
}

// ---------------------------------------------------------------- IDS
/// Unidad systemd de usuario del IDS (`pkg/furimodem-ids.service`). El .deb
/// la instala en /usr/lib/systemd/user sin habilitarla: se arranca, se para y
/// se habilita desde la pestaña IDS.
const IDS_UNIT: &str = "furimodem-ids.service";
/// Enlace global que dejaba el paquete 0.1.0 (habilitada para todos los
/// usuarios). `systemctl --user disable` no lo puede quitar.
const IDS_GLOBAL_WANTS: &str = "/etc/systemd/user/default.target.wants/furimodem-ids.service";
const IDS_SVC_DESC: &str = "fmd-ids como servicio systemd de usuario; las alertas salen debajo";

/// Estado del servicio del IDS según `systemctl --user`.
enum IdsSvc {
    /// Salida de `is-active` / `is-enabled` y si sigue el enlace global.
    Unit { active: String, enabled: String, global: bool },
    /// No hay unidad (build de desarrollo sin el .deb).
    Missing,
    /// systemctl no responde (sin systemd, sin sesión de usuario…).
    Fail(String),
}

/// `systemctl --user <verbo> furimodem-ids.service` → (éxito, stdout, primera
/// línea de stderr). Bloquea: sólo desde un hilo. LC_ALL=C para que los
/// mensajes que se miran (No such file…) no dependan del idioma.
fn ids_systemctl(verb: &str) -> Result<(bool, String, String), String> {
    let o = Command::new("systemctl")
        .args(["--user", verb, IDS_UNIT])
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("systemctl: {e}"))?;
    let err = String::from_utf8_lossy(&o.stderr);
    let err = err.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("").to_string();
    Ok((o.status.success(), String::from_utf8_lossy(&o.stdout).trim().to_string(), err))
}

fn ids_svc_state() -> IdsSvc {
    let (_, enabled, err) = match ids_systemctl("is-enabled") {
        Ok(r) => r,
        Err(e) => return IdsSvc::Fail(e),
    };
    // systemd reciente imprime «not-found»; los viejos sólo lo dicen por stderr
    if enabled == "not-found" || err.contains("No such file") {
        return IdsSvc::Missing;
    }
    if enabled.is_empty() {
        return IdsSvc::Fail(if err.is_empty() { "sin respuesta".into() } else { err });
    }
    let active = match ids_systemctl("is-active") {
        Ok((_, a, _)) if !a.is_empty() => a,
        Ok((_, _, e)) => return IdsSvc::Fail(e),
        Err(e) => return IdsSvc::Fail(e),
    };
    let global = Path::new(IDS_GLOBAL_WANTS).symlink_metadata().is_ok();
    IdsSvc::Unit { active, enabled, global }
}

/// Fila «Hay otro IDS en marcha»: quién tiene el cerrojo de instancia única
/// (`furimodem::idslock`) mientras el servicio de esta app no está activo.
fn ids_other_text(h: &idslock::Holder) -> String {
    let quien = match (h.name.as_str(), h.pid) {
        ("?", Some(p)) => format!("un IDS sin nombre (pid {p})"),
        ("?", None) => "un IDS sin nombre".to_string(),
        ("fmd-ids", Some(p)) => format!("fmd-ids fuera del servicio (pid {p})"),
        (n, Some(p)) => format!("{n} (pid {p})"),
        (n, None) => n.to_string(),
    };
    format!("{quien}. Sólo puede haber un IDS: mientras siga, «IDS activo» no arranca fmd-ids.")
}

/// start / stop / enable / disable; `Some(error)` si systemctl falla.
fn ids_svc_action(verb: &str) -> Option<String> {
    match ids_systemctl(verb) {
        Ok((true, _, _)) => None,
        Ok((false, _, e)) if !e.is_empty() => Some(e),
        Ok((false, _, _)) => Some(format!("systemctl --user {verb} falló")),
        Err(e) => Some(e),
    }
}

fn json_field(line: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let i = line.find(&pat)? + pat.len();
    let mut out = String::new();
    let mut esc = false;
    for c in line[i..].chars() {
        if esc {
            out.push(match c { 'n' => '\n', 't' => '\t', 'r' => '\r', o => o });
            esc = false;
        } else if c == '\\' {
            esc = true;
        } else if c == '"' {
            return Some(out);
        } else {
            out.push(c);
        }
    }
    None
}

/// `2026-10-22T18:03:22+02:00` -> `22/10/26-18:03`
fn short_ts(ts: &str) -> String {
    let date = ts.get(0..10).unwrap_or("");
    let time = ts.get(11..16).unwrap_or("");
    let p: Vec<&str> = date.split('-').collect();
    if p.len() == 3 {
        format!("{:02}/{}/{}-{}", p[2].parse::<u32>().unwrap_or(0), p[1],
                &p[0][p[0].len().saturating_sub(2)..], time)
    } else {
        format!("{date}-{time}")
    }
}

/// Nivel de color de una alerta del IDS: lo decide el propio IDS con su
/// `severity` (crítica = petición de localización, aviso = seguridad o red
/// anómala, info = contexto), así que la GUI no mantiene su propia lista de
/// claves que se quede vieja.
fn severity_tier(sev: &str) -> u8 {
    match sev {
        "critical" => 0,
        "warning" => 1,
        _ => 2,
    }
}

fn tier_color(t: u8) -> &'static str {
    match t {
        0 => "#f7768e", // alto: petición de localización
        1 => "#ff9e64", // medio: seguridad / movilidad anómala
        _ => "#6b7089", // bajo: contexto
    }
}

fn ids_markup(line: &str) -> Option<String> {
    let key = json_field(line, "key")?;
    let title = json_field(line, "title").unwrap_or_else(|| key.clone());
    let text = json_field(line, "text").unwrap_or_default();
    let ts = json_field(line, "ts").unwrap_or_default();
    let sev = json_field(line, "severity").unwrap_or_default();
    let color = tier_color(severity_tier(&sev));
    let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    Some(format!(
        "<span foreground=\"#414868\">{}</span> <b><span foreground=\"{color}\">{}</span></b>\n<span foreground=\"#a9b1d6\">{}</span>",
        esc(&short_ts(&ts)), esc(&title), esc(text.trim())
    ))
}

// ---------------------------------------------------------------- lppguard (Spoof)
// Falseo LPP del módem: la imagen parcheada contesta 0,0 a las peticiones
// A-GNSS y rechaza E-CID/OTDOA. La GUI no escribe nada por su cuenta: habla
// con dos ayudantes del paquete (pkg/), uno que sólo lee (polkit sin
// contraseña) y otro que cambia la imagen (contraseña de administrador).

/// `all` → líneas `clave: valor` y `veredicto <técnica>: ESTADO - texto`;
/// sale con 2 si no pudo leer. Con LPPGUARD_IMG=<fichero> y sin pkexec
/// evalúa ese fichero como usuario normal.
const LPPGUARD_TECH: &str = "/usr/libexec/furimodem-debug/lppguard-tech.sh";
/// `stock` / `apply <img>`: líneas `paso:` y al final una `ok:` (0) o
/// `error:` (1). Escribe md1img_a y hace falta reiniciar.
const MODEM_IMAGE: &str = "/usr/libexec/furimodem-debug/fmd-modem-image";
/// Imagen que se propone al activar el falseo (en la home), si existe.
const PATCHED_IMG: &str = "modem-patched.img";

const LPP_DESC: &str = "Imagen del módem en md1img_a. Cambiarla pide la contraseña de \
    administrador y un reinicio. Cada actualización del paquete krypton-modem-image \
    vuelve a escribir la de serie (y quita el falseo).";
const LPP_SW_SUB: &str = "Encender escribe una imagen que falsea; apagar, la de serie. \
    Antes se vuelve a leer la imagen del módem y sólo se escribe si hace falta.";
const LPP_PEND: &str = "El cambio de imagen se aplica al reiniciar el teléfono.";
/// Nombre de esta app en /run/md1img/pending (lo escribe fmd-modem-image).
const LPP_APP: &str = "furimodem-debug";

/// Técnicas de `lppguard-tech.sh all` que se enseñan, en orden: (clave,
/// título de la fila). Sólo las comprobadas; las demás (EM/AT, OTDOA,
/// LPPe, guarda de inyección) están en el TODO con el motivo.
const LPP_TECHS: &[(&str, &str)] = &[
    ("gnss", "GNSS (A-GNSS)"),
    ("ecid", "E-CID"),
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Falseo {
    Activo,
    Desactivado,
    #[default]
    Desconocido,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Veredicto {
    tech: String,
    /// ACTIVA, INACTIVA, RECHAZA, MINIMIZA, REAL, PARCIAL, DESCONOCIDO…
    estado: String,
    texto: String,
}

/// Salida de `lppguard-tech.sh all`, ya troceada.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct LppStatus {
    /// ¿Es la imagen de serie del sistema? `None` = desconocido.
    serie: Option<bool>,
    falseo: Falseo,
    /// Se escribió una imagen en este arranque: el módem sigue con la vieja.
    pendiente: bool,
    /// Qué app la escribió (`pendiente-de:`, de /run/md1img/pending).
    pendiente_de: Option<String>,
    imagen: String,
    avisos: Vec<String>,
    error: Option<String>,
    veredictos: Vec<Veredicto>,
}

impl LppStatus {
    fn veredicto(&self, tech: &str) -> Option<&Veredicto> {
        self.veredictos.iter().rev().find(|v| v.tech == tech)
    }

    /// sha256 de md1img_a (de `imagen: <nombre> sha256=<sha>`); sin él, la
    /// línea entera.
    fn sha(&self) -> &str {
        match self.imagen.split_once("sha256=") {
            Some((_, s)) => s.split_whitespace().next().unwrap_or(""),
            None => self.imagen.trim(),
        }
    }
}

fn parse_si(v: &str) -> Option<bool> {
    match v.split_whitespace().next().unwrap_or("").to_lowercase().as_str() {
        "si" | "sí" | "yes" | "true" | "1" => Some(true),
        "no" | "false" | "0" => Some(false),
        _ => None,
    }
}

/// Trocea la salida de `lppguard-tech.sh`. Lo que no entiende lo ignora:
/// así una versión nueva del script con más claves no rompe la pestaña.
fn parse_lppguard(out: &str) -> LppStatus {
    let mut st = LppStatus::default();
    for l in out.lines().map(str::trim) {
        if let Some(rest) = l.strip_prefix("veredicto ") {
            if let Some((tech, v)) = rest.split_once(':') {
                let v = v.trim();
                let (estado, texto) = v.split_once(" - ")
                    .or_else(|| v.split_once(' '))
                    .unwrap_or((v, ""));
                st.veredictos.push(Veredicto {
                    tech: tech.trim().to_string(),
                    estado: estado.trim().to_string(),
                    texto: texto.trim().to_string(),
                });
            }
            continue;
        }
        let Some((k, v)) = l.split_once(':') else { continue };
        let v = v.trim();
        match k.trim() {
            "serie" => st.serie = parse_si(v),
            "falseo" => {
                st.falseo = match v.split_whitespace().next().unwrap_or("").to_lowercase().as_str() {
                    "activo" => Falseo::Activo,
                    "desactivado" => Falseo::Desactivado,
                    _ => Falseo::Desconocido,
                }
            }
            "pendiente-reinicio" => st.pendiente = parse_si(v) == Some(true),
            "pendiente-de" if !v.is_empty() => st.pendiente_de = Some(v.to_string()),
            "imagen" => st.imagen = v.to_string(),
            "aviso" => st.avisos.push(v.to_string()),
            "error" if st.error.is_none() => st.error = Some(v.to_string()),
            _ => {}
        }
    }
    st
}

fn first_line(s: &str) -> Option<String> {
    s.lines().map(str::trim).find(|l| !l.is_empty()).map(str::to_string)
}

/// Resultado de `lppguard-tech.sh all` según el código de salida: 0 = leído;
/// 2 = no pudo leer (trae su `error:`); 126 = pkexec cancelado; otro = fallo
/// de pkexec/sudo (el motivo va por stderr).
fn lppguard_result(code: Option<i32>, stdout: &str, stderr: &str) -> Result<LppStatus, String> {
    let st = parse_lppguard(stdout);
    match code {
        Some(0) => Ok(st),
        Some(126) => Err("autorización cancelada".into()),
        _ => Err(st.error.or_else(|| first_line(stderr)).unwrap_or_else(|| match code {
            Some(c) => format!("salió con código {c}"),
            None => "terminado por una señal".into(),
        })),
    }
}

/// Una línea de `fmd-modem-image`.
#[derive(Debug, PartialEq, Eq)]
enum ImgLine {
    Paso(String),
    Ok(String),
    Error(String),
    Otra(String),
}

fn parse_img_line(l: &str) -> ImgLine {
    let l = l.trim();
    if let Some(r) = l.strip_prefix("paso:") {
        ImgLine::Paso(r.trim().to_string())
    } else if let Some(r) = l.strip_prefix("ok:") {
        ImgLine::Ok(r.trim().to_string())
    } else if let Some(r) = l.strip_prefix("error:") {
        ImgLine::Error(r.trim().to_string())
    } else {
        ImgLine::Otra(l.to_string())
    }
}

/// Cómo acabó `fmd-modem-image`.
#[derive(Debug, PartialEq, Eq)]
enum ImgFin {
    Ok(String),
    Error(String),
    /// pkexec no lo lanzó: contraseña cancelada o sin autorización. No se
    /// ha escrito nada y no se prueba por otra vía.
    Cancelado,
}

/// Manda la última línea `ok:`/`error:` del ayudante; sin ella, el código
/// de salida (126/127 = pkexec cancelado o sin autorización) y stderr.
fn img_result(code: Option<i32>, fin: Option<Result<String, String>>, stderr: &str) -> ImgFin {
    match (fin, code) {
        (Some(Ok(m)), Some(0)) => ImgFin::Ok(m),
        (Some(Err(e)), _) => ImgFin::Error(e),
        (Some(Ok(m)), c) => ImgFin::Error(format!("{m} (pero salió con código {})",
                                                  c.map_or("?".into(), |c| c.to_string()))),
        (None, Some(0)) => ImgFin::Ok("terminado (sin línea «ok:»)".into()),
        (None, Some(126 | 127)) => ImgFin::Cancelado,
        (None, c) => ImgFin::Error(first_line(stderr).unwrap_or_else(|| match c {
            Some(c) => format!("salió con código {c} sin decir por qué"),
            None => "terminado por una señal".into(),
        })),
    }
}

/// Pruebas en el PC: FMD_HELPERS=<dir> con ayudantes falsos de mismo nombre
/// (y un `reboot`); se lanzan tal cual, sin pkexec ni sudo.
fn helpers_dev() -> Option<PathBuf> {
    std::env::var_os("FMD_HELPERS").map(PathBuf::from)
}

fn helper(path: &str) -> PathBuf {
    match helpers_dev() {
        Some(d) => d.join(Path::new(path).file_name().unwrap_or_default()),
        None => PathBuf::from(path),
    }
}

/// Formas de lanzar el estado (sólo lee) como root, en orden. Mismo
/// criterio que lxc_sh: pkexec si hay sesión gráfica; si no, o si polkit no
/// lo autoriza, `sudo -n`.
fn status_attempts(bin: &Path, args: &[&OsStr]) -> Vec<Command> {
    let mut v = Vec::new();
    if helpers_dev().is_some() {
        v.push(Command::new(bin));
    } else {
        if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some() {
            let mut c = Command::new("pkexec");
            c.arg(bin);
            v.push(c);
        }
        let mut c = Command::new("sudo");
        c.arg("-n").arg(bin);
        v.push(c);
    }
    for c in &mut v {
        c.args(args).stdin(Stdio::null());
    }
    v
}

/// La escritura va SÓLO por pkexec (contraseña de administrador): si se
/// cancela no se escribe por otra vía, así que aquí no hay `sudo -n`.
fn write_cmd(bin: &Path, args: &[&OsStr]) -> Command {
    let mut c = if helpers_dev().is_some() {
        Command::new(bin)
    } else {
        let mut c = Command::new("pkexec");
        c.arg(bin);
        c
    };
    c.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    c
}

/// pkexec no llegó a lanzar el estado (sin autorización, 127): se prueba
/// con `sudo -n`. 126 (diálogo cancelado) no: el usuario dijo que no.
fn pkexec_refused(c: &Command, code: Option<i32>, stdout_empty: bool) -> bool {
    c.get_program() == "pkexec" && code == Some(127) && stdout_empty
}

/// Estado de md1img_a (privilegiado) o de un fichero `img` (como usuario
/// normal). Bloquea: sólo desde un hilo.
fn lppguard_status(img: Option<&Path>) -> Result<LppStatus, String> {
    let bin = helper(LPPGUARD_TECH);
    let mut attempts = match img {
        Some(p) => {
            let mut c = Command::new(&bin);
            c.arg("all").env("LPPGUARD_IMG", p).stdin(Stdio::null());
            vec![c]
        }
        None => status_attempts(&bin, &[OsStr::new("all")]),
    };
    let n = attempts.len();
    let mut last = format!("no se pudo lanzar {}", bin.display());
    for (i, c) in attempts.iter_mut().enumerate() {
        match c.output() {
            Ok(o) => {
                if i + 1 < n && pkexec_refused(c, o.status.code(), o.stdout.is_empty()) {
                    continue;
                }
                return lppguard_result(o.status.code(), &String::from_utf8_lossy(&o.stdout),
                                       &String::from_utf8_lossy(&o.stderr));
            }
            Err(e) => last = format!("{}: {e}", c.get_program().to_string_lossy()),
        }
    }
    Err(last)
}

/// `fmd-modem-image <args>` por pkexec; cada `paso:` sale por `tx` mientras
/// trabaja. Bloquea: sólo desde un hilo.
fn modem_image(args: &[&OsStr], tx: &Sender<SpoofMsg>) -> ImgFin {
    let bin = helper(MODEM_IMAGE);
    if !bin.exists() {
        return ImgFin::Error(format!("falta {}", bin.display()));
    }
    let mut c = write_cmd(&bin, args);
    let mut child = match c.spawn() {
        Ok(ch) => ch,
        Err(e) => return ImgFin::Error(format!("{}: {e}", c.get_program().to_string_lossy())),
    };
    // stderr en otro hilo: con el pipe lleno el ayudante se quedaría parado
    let err = child.stderr.take().map(|mut s| std::thread::spawn(move || {
        let mut b = String::new();
        let _ = s.read_to_string(&mut b);
        b
    }));
    let mut fin = None;
    let mut lines = 0usize;
    if let Some(out) = child.stdout.take() {
        for l in BufReader::new(out).lines().map_while(Result::ok) {
            if l.trim().is_empty() {
                continue;
            }
            lines += 1;
            match parse_img_line(&l) {
                ImgLine::Paso(p) | ImgLine::Otra(p) => { let _ = tx.send(SpoofMsg::Paso(p)); }
                ImgLine::Ok(m) => fin = Some(Ok(m)),
                ImgLine::Error(e) => fin = Some(Err(e)),
            }
        }
    }
    let code = child.wait().ok().and_then(|s| s.code());
    let stderr = err.and_then(|h| h.join().ok()).unwrap_or_default();
    // 126/127 sólo es «cancelado» si el ayudante no llegó a decir nada
    let code = if lines > 0 && fin.is_none() && matches!(code, Some(126 | 127)) { Some(1) } else { code };
    img_result(code, fin, &stderr)
}

/// `systemctl reboot` (logind se lo permite a la sesión activa). Con
/// FMD_HELPERS ejecuta `<dir>/reboot`: las pruebas no reinician nada.
fn reboot_now() -> Result<(), String> {
    let mut c = match helpers_dev() {
        Some(d) => Command::new(d.join("reboot")),
        None => {
            let mut c = Command::new("systemctl");
            c.arg("reboot");
            c
        }
    };
    let o = c.stdin(Stdio::null()).output().map_err(|e| format!("systemctl: {e}"))?;
    if o.status.success() {
        Ok(())
    } else {
        Err(first_line(&String::from_utf8_lossy(&o.stderr))
            .unwrap_or_else(|| "systemctl reboot falló".into()))
    }
}

/// Estado corto para el sufijo de cada fila.
fn estado_corto(estado: &str) -> String {
    match estado {
        "ACTIVA" => "activa".into(),
        "INACTIVA" => "inactiva".into(),
        "RECHAZA" => "rechaza".into(),
        "MINIMIZA" => "minimiza".into(),
        "REAL" => "real".into(),
        "PARCIAL" => "parcial".into(),
        "DESCONOCIDO" | "" => "desconocido".into(),
        otro => otro.to_lowercase().replace('-', " "),
    }
}

/// Color del estado con la paleta del IDS: verde = protege, rojo = la red
/// recibe datos reales de posición, naranja = dudoso o sin comprobar.
fn estado_color(estado: &str) -> &'static str {
    match estado {
        "ACTIVA" | "RECHAZA" => "#9ece6a",
        "REAL" | "INACTIVA" => tier_color(0),
        _ => tier_color(1),
    }
}

/// Qué significa cada veredicto en su fila (el 0,0 sale del firmware del
/// módem, no del AP). Sólo lo comprobado: con otro texto del script (otra
/// imagen, otras coordenadas) `None` y se enseña el texto tal cual.
fn tech_label(tech: &str, v: &Veredicto) -> Option<&'static str> {
    Some(match (tech, v.estado.as_str()) {
        ("gnss", "ACTIVA") if v.texto.contains("lat=0 lon=0") => "posición fija 0,0 desde el firmware del módem",
        ("gnss", "INACTIVA") => "el módem contesta con la posición real del GNSS",
        ("gnss", "PARCIAL") => "imagen incoherente: no fiarse",
        ("ecid", "RECHAZA") if v.texto.contains("requestedMethodNotSupported") => {
            "rechazado: el módem contesta «método no soportado»"
        }
        ("ecid", "REAL") => "el módem entrega las medidas reales de las celdas",
        _ => return None,
    })
}

/// Subtítulo de la fila de una técnica: la etiqueta o, sin ella, el texto
/// del script.
fn tech_sub(tech: &str, v: &Veredicto) -> String {
    match tech_label(tech, v) {
        Some(l) => l.to_string(),
        None if v.texto.is_empty() => estado_corto(&v.estado),
        None => v.texto.clone(),
    }
}

/// `parche+lppe-off sha256=c2785…` → `parche+lppe-off · c278528b0aec…`
fn imagen_corta(imagen: &str) -> String {
    if imagen.is_empty() {
        return "?".into();
    }
    match imagen.split_once("sha256=") {
        Some((nombre, sha)) => {
            let sha: String = sha.trim().chars().take(12).collect();
            let nombre = nombre.trim();
            if nombre.is_empty() { format!("{sha}…") } else { format!("{nombre} · {sha}…") }
        }
        None => imagen.to_string(),
    }
}

/// Fila «Imagen del módem»: el estado real de md1img_a y su color.
fn lpp_image_state(st: &LppStatus) -> (&'static str, &'static str) {
    match (st.falseo, st.serie) {
        (Falseo::Activo, _) => ("falseo activo", "#9ece6a"),
        (Falseo::Desactivado, Some(false)) => ("sin falseo (no es la de serie)", tier_color(1)),
        (Falseo::Desactivado, _) => ("de serie", tier_color(2)),
        (Falseo::Desconocido, _) => ("desconocida", tier_color(1)),
    }
}

/// Quién escribió la imagen pendiente de reinicio.
fn lpp_writer(st: &LppStatus) -> String {
    match st.pendiente_de.as_deref() {
        Some(LPP_APP) => format!("esta app ({LPP_APP})"),
        Some("desconocido") | None => "una app desconocida".into(),
        Some(app) => app.to_string(),
    }
}

/// Subtítulo de «Imagen del módem». El script lee la partición: es lo que
/// arrancará, no lo que corre ahora (tras una actualización del sistema el
/// módem sigue con la vieja hasta reiniciar).
fn lpp_image_detail(st: &LppStatus) -> String {
    let serie = match st.serie {
        Some(true) => "la de serie",
        Some(false) => "no es la de serie",
        None => "sin comparar con la de serie",
    };
    // quién la escribió va en la fila «Reinicio pendiente»
    let cuando = if st.pendiente {
        "el módem la cargará al reiniciar; hasta entonces sigue con la anterior".to_string()
    } else {
        "es la imagen que arrancará el módem".into()
    };
    format!("{} ({serie})\n{cuando}", imagen_corta(&st.imagen))
}

/// Qué ha cambiado en md1img_a entre el estado en que se basó la
/// confirmación y el que se acaba de leer. Vacío = se puede escribir.
fn lpp_cambios(antes: &LppStatus, ahora: &LppStatus) -> Vec<String> {
    let mut v = Vec::new();
    if antes.sha() != ahora.sha() {
        v.push(format!("imagen {} → {}", imagen_corta(&antes.imagen), imagen_corta(&ahora.imagen)));
    }
    if antes.falseo != ahora.falseo {
        v.push(format!("estado: {} → {}", lpp_image_state(antes).0, lpp_image_state(ahora).0));
    }
    if antes.pendiente != ahora.pendiente || antes.pendiente_de != ahora.pendiente_de {
        let p = |st: &LppStatus| if st.pendiente { format!("pendiente de {}", lpp_writer(st)) } else { "nada".into() };
        v.push(format!("reinicio pendiente: {} → {}", p(antes), p(ahora)));
    }
    v
}

fn esc(s: &str) -> String {
    glib::markup_escape_text(s).to_string()
}

/// ¿Es un sha256 en minúscula (lo que acepta `--si-es`)?
fn sha_valido(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Qué se escribe en md1img_a.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Escritura {
    /// La de serie: desactiva el falseo.
    Stock,
    /// Otra imagen (la que falsea), ruta absoluta.
    Apply(PathBuf),
}

impl Escritura {
    /// Posición del interruptor si sale bien.
    fn activa(&self) -> bool {
        matches!(self, Escritura::Apply(_))
    }
}

/// Para qué se pide el estado de md1img_a: cada respuesta vuelve con lo suyo
/// (una consulta de «refrescar» en vuelo no vale como comprobación).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Para {
    /// Abrir la pestaña o refrescar.
    Ver,
    /// Se encendió el interruptor: ¿ya falsea?
    Activar,
    /// Se apagó: ¿falsea?
    Desactivar,
    /// Justo antes de escribir: tiene que seguir como al confirmar.
    Escribir(Escritura),
}

enum SpoofJob {
    Status(Para),
    Eval(PathBuf),
    /// Escritura y el sha de md1img_a que se confirmó (va al ayudante como
    /// `--si-es`: no escribe si otra app la ha cambiado tras la contraseña).
    Write(Escritura, String),
    Reboot,
}

enum SpoofMsg {
    Status(Para, Result<LppStatus, String>),
    Eval(PathBuf, Result<LppStatus, String>),
    Paso(String),
    Done(Escritura, ImgFin),
    Reboot(Result<(), String>),
}

/// Un único hilo, en orden: un estado pedido durante una escritura espera a
/// que acabe.
fn spoof_worker(jobs: Receiver<SpoofJob>, tx: Sender<SpoofMsg>) {
    while let Ok(j) = jobs.recv() {
        let m = match j {
            SpoofJob::Status(para) => SpoofMsg::Status(para, lppguard_status(None)),
            SpoofJob::Eval(p) => {
                let r = lppguard_status(Some(&p));
                SpoofMsg::Eval(p, r)
            }
            SpoofJob::Write(w, si_es) => {
                let mut args: Vec<&OsStr> = Vec::new();
                if sha_valido(&si_es) {
                    args.push(OsStr::new("--si-es"));
                    args.push(OsStr::new(si_es.as_str()));
                }
                match &w {
                    Escritura::Stock => args.push(OsStr::new("stock")),
                    Escritura::Apply(p) => {
                        args.push(OsStr::new("apply"));
                        args.push(p.as_os_str());
                    }
                }
                let r = modem_image(&args, &tx);
                SpoofMsg::Done(w, r)
            }
            SpoofJob::Reboot => SpoofMsg::Reboot(reboot_now()),
        };
        if tx.send(m).is_err() {
            break;
        }
    }
}

/// Confirmación con AdwAlertDialog. `resps`: (id, texto, apariencia), la
/// primera es la de cancelar (también Esc). `f` recibe el id una sola vez.
/// Pruebas: con FMD_HELPERS y FMD_SPOOF_OK contesta sola la última
/// respuesta habilitada.
fn spoof_confirm(parent: &impl IsA<gtk::Widget>, heading: &str, body: &str,
                 resps: &[(&str, &str, adw::ResponseAppearance)], off: &[&str],
                 f: impl Fn(&str) + 'static) {
    let d = adw::AlertDialog::new(Some(heading), None);
    d.set_body_use_markup(true);
    d.set_body(body);
    for (id, txt, ap) in resps {
        d.add_response(id, txt);
        d.set_response_appearance(id, *ap);
    }
    for id in off {
        d.set_response_enabled(id, false);
    }
    let cancel = resps.first().map(|r| r.0).unwrap_or("cancel");
    d.set_close_response(cancel);
    d.set_default_response(Some(cancel));
    let done = Rc::new(Cell::new(false));
    let f = Rc::new(f);
    {
        let (done, f) = (done.clone(), f.clone());
        d.connect_response(None, move |_, id| {
            if !done.replace(true) {
                f(id);
            }
        });
    }
    d.present(Some(parent));
    if helpers_dev().is_some() && std::env::var_os("FMD_SPOOF_OK").is_some() {
        let auto = resps.iter().rev().map(|r| r.0).find(|id| !off.contains(id))
            .unwrap_or(cancel).to_string();
        glib::timeout_add_seconds_local(2, move || {
            if !done.replace(true) {
                d.force_close();
                f(&auto);
            }
            glib::ControlFlow::Break
        });
    }
}

/// Pestaña Spoof. Todo en el hilo de GTK; los ayudantes van en spoof_worker
/// y sus respuestas se leen con un temporizador que sólo vive mientras hay
/// algo pedido (nada de sondeo con la pestaña oculta).
///
/// El estado real de md1img_a está en la fila «Imagen del módem». El
/// interruptor no lo copia: arranca apagado y es una orden. Al moverlo se
/// vuelve a leer md1img_a y sólo se escribe si hace falta (otra app, como
/// lppguard, puede haberla cambiado); justo antes de escribir se lee otra vez
/// y, si algo cambió desde la confirmación, no se escribe.
struct Spoof {
    page: GBox,
    group: PreferencesGroup,
    refresh_btn: Button,
    img_row: ActionRow,
    img_state: Label,
    sw: Switch,
    reboot_row: ActionRow,
    reboot_btn: Button,
    op_row: ActionRow,
    spinner: gtk::Spinner,
    techs: Vec<(&'static str, ActionRow, Label)>,
    jobs: Sender<SpoofJob>,
    msgs: Receiver<SpoofMsg>,
    /// trabajos mandados sin respuesta final
    pending: Cell<usize>,
    status_pending: Cell<bool>,
    /// interruptor movido desde código: que no lance sus handlers
    suppress: Cell<bool>,
    /// posición del interruptor fuera de una orden: apagado al abrir la app;
    /// sólo cambia cuando una orden acaba bien o no hacía falta
    sw_pos: Cell<bool>,
    /// orden (cambio de imagen o reinicio) en marcha, desde que se toca hasta que acaba
    busy: Cell<bool>,
    last: RefCell<Option<LppStatus>>,
    /// estado de md1img_a en el que se basa la confirmación en curso
    base: RefCell<Option<LppStatus>>,
    steps: RefCell<Vec<String>>,
    /// GtkFileChooserNative no se mantiene vivo solo
    chooser: RefCell<Option<gtk::FileChooserNative>>,
    hook_done: Cell<bool>,
}

impl Spoof {
    fn build(nb: &ViewStack) -> GBox {
        let page = GBox::new(gtk::Orientation::Vertical, 0);
        let prefs = PreferencesPage::new();
        prefs.set_vexpand(true);
        page.append(&prefs);

        let group = PreferencesGroup::new();
        group.set_title("Falseo LPP del módem");
        group.set_description(Some(LPP_DESC));
        let refresh_btn = Button::from_icon_name("view-refresh-symbolic");
        refresh_btn.add_css_class("flat");
        refresh_btn.set_valign(gtk::Align::Center);
        refresh_btn.set_tooltip_text(Some("Volver a leer el estado"));
        group.set_header_suffix(Some(&refresh_btn));

        // lo que hay de verdad en md1img_a
        let img_state = Label::new(None);
        img_state.set_valign(gtk::Align::Center);
        let img_row = ActionRow::new();
        img_row.set_title("Imagen del módem");
        img_row.set_subtitle("consultando…");
        img_row.set_subtitle_lines(0);
        img_row.add_suffix(&img_state);
        group.add(&img_row);

        let sw = Switch::new();
        sw.set_valign(gtk::Align::Center);
        sw.set_sensitive(false);
        let row = ActionRow::new();
        row.set_title("Falseo LPP");
        row.set_subtitle(LPP_SW_SUB);
        row.set_subtitle_lines(0);
        row.add_suffix(&sw);
        row.set_activatable_widget(Some(&sw));
        group.add(&row);

        let reboot_btn = Button::with_label("Reiniciar ahora");
        reboot_btn.set_valign(gtk::Align::Center);
        reboot_btn.add_css_class("suggested-action");
        let reboot_row = ActionRow::new();
        reboot_row.set_title("Reinicio pendiente");
        reboot_row.set_subtitle(LPP_PEND);
        reboot_row.set_subtitle_lines(0);
        reboot_row.add_suffix(&reboot_btn);
        reboot_row.set_visible(false);
        group.add(&reboot_row);

        let spinner = gtk::Spinner::new();
        spinner.set_valign(gtk::Align::Center);
        let op_row = ActionRow::new();
        op_row.set_title_lines(0);
        op_row.set_subtitle_lines(0);
        op_row.set_subtitle_selectable(true);
        op_row.add_suffix(&spinner);
        op_row.set_visible(false);
        group.add(&op_row);
        prefs.add(&group);

        let tgroup = PreferencesGroup::new();
        tgroup.set_title("Qué hace la imagen");
        tgroup.set_description(Some("Respuesta del módem a cada técnica de posicionamiento"));
        let mut techs = Vec::new();
        for (key, title) in LPP_TECHS {
            let r = ActionRow::new();
            r.set_title(title);
            r.set_subtitle("…");
            r.set_subtitle_lines(0);
            let l = Label::new(None);
            l.set_valign(gtk::Align::Center);
            r.add_suffix(&l);
            tgroup.add(&r);
            techs.push((*key, r, l));
        }
        prefs.add(&tgroup);

        let (jtx, jrx) = channel::<SpoofJob>();
        let (mtx, mrx) = channel::<SpoofMsg>();
        std::thread::spawn(move || spoof_worker(jrx, mtx));

        let s = Rc::new(Spoof {
            page: page.clone(), group, refresh_btn: refresh_btn.clone(), img_row, img_state,
            sw: sw.clone(), reboot_row, reboot_btn: reboot_btn.clone(), op_row, spinner,
            techs, jobs: jtx, msgs: mrx, pending: Cell::new(0),
            status_pending: Cell::new(false), suppress: Cell::new(false), sw_pos: Cell::new(false),
            busy: Cell::new(false), last: RefCell::new(None), base: RefCell::new(None),
            steps: RefCell::new(Vec::new()), chooser: RefCell::new(None), hook_done: Cell::new(false),
        });
        {
            let s = s.clone();
            sw.connect_state_set(move |_, on| {
                if !s.suppress.get() {
                    s.on_switch(on);
                }
                glib::Propagation::Proceed
            });
        }
        {
            let s = s.clone();
            refresh_btn.connect_clicked(move |_| s.refresh());
        }
        {
            let s = s.clone();
            reboot_btn.connect_clicked(move |_| s.ask_reboot());
        }
        // estado al abrir la pestaña (y tras cada cambio); nada en segundo plano
        {
            let s = s.clone();
            nb.connect_visible_child_name_notify(move |nb| {
                if nb.visible_child_name().as_deref() == Some("spoof") {
                    s.refresh();
                }
            });
        }
        page
    }

    fn send(self: &Rc<Self>, j: SpoofJob) {
        // sin hilo (no debería pasar) la pestaña no se queda «ocupada» para siempre
        if let Err(std::sync::mpsc::SendError(j)) = self.jobs.send(j) {
            let e = "el hilo de lppguard no responde".to_string();
            self.on_msg(match j {
                SpoofJob::Status(para) => SpoofMsg::Status(para, Err(e)),
                SpoofJob::Eval(p) => SpoofMsg::Eval(p, Err(e)),
                SpoofJob::Write(w, _) => SpoofMsg::Done(w, ImgFin::Error(e)),
                SpoofJob::Reboot => SpoofMsg::Reboot(Err(e)),
            });
            return;
        }
        self.pending.set(self.pending.get() + 1);
        if self.pending.get() > 1 {
            return; // ya hay un temporizador leyendo
        }
        let s = self.clone();
        glib::timeout_add_local(Duration::from_millis(150), move || {
            while let Ok(m) = s.msgs.try_recv() {
                let fin = !matches!(m, SpoofMsg::Paso(_));
                s.on_msg(m);
                if fin {
                    s.pending.set(s.pending.get().saturating_sub(1));
                }
            }
            if s.pending.get() == 0 { glib::ControlFlow::Break } else { glib::ControlFlow::Continue }
        });
    }

    fn refresh(self: &Rc<Self>) {
        if self.busy.get() || self.status_pending.get() {
            return;
        }
        if !helper(LPPGUARD_TECH).exists() {
            self.show_missing();
            return;
        }
        self.status_pending.set(true);
        self.refresh_btn.set_sensitive(false);
        self.send(SpoofJob::Status(Para::Ver));
    }

    /// Interruptor y botones sin lanzar sus handlers. Durante una orden el
    /// interruptor se queda como lo dejó el usuario (y bloqueado); al acabar
    /// vuelve a `sw_pos`.
    fn reflect(&self) {
        let busy = self.busy.get();
        if !busy && self.sw.is_active() != self.sw_pos.get() {
            self.suppress.set(true);
            self.sw.set_active(self.sw_pos.get());
            self.suppress.set(false);
        }
        let can_write = helper(MODEM_IMAGE).exists() && helper(LPPGUARD_TECH).exists();
        self.sw.set_sensitive(!busy && can_write);
        self.reboot_btn.set_sensitive(!busy);
        self.refresh_btn.set_sensitive(!busy && !self.status_pending.get());
    }

    fn show_missing(&self) {
        *self.last.borrow_mut() = None;
        self.reboot_row.set_visible(false);
        self.img_row.set_sensitive(false);
        self.img_row.set_subtitle("lppguard no está instalado");
        self.img_state.set_text("");
        for (_, r, l) in &self.techs {
            r.set_sensitive(false);
            r.set_subtitle("sin datos");
            l.set_text("");
        }
        self.group.set_description(Some(&format!(
            "Falta {} (¿build de desarrollo?): instala el paquete .deb para ver y cambiar \
             la imagen del módem.", esc(&helper(LPPGUARD_TECH).display().to_string()))));
        self.reflect();
    }

    fn show_status(&self, r: Result<LppStatus, String>) {
        let mut desc = String::from(LPP_DESC);
        self.img_row.set_sensitive(true);
        match &r {
            Ok(st) => {
                let (txt, color) = lpp_image_state(st);
                self.img_state.set_markup(&format!("<b><span foreground=\"{color}\">{}</span></b>", esc(txt)));
                self.img_row.set_subtitle(&esc(&lpp_image_detail(st)));
                self.reboot_row.set_visible(st.pendiente);
                self.reboot_row.set_subtitle(&esc(&format!("Escrita por {}. {LPP_PEND}", lpp_writer(st))));
                for (tech, row, lab) in &self.techs {
                    row.set_sensitive(true);
                    match st.veredicto(tech) {
                        Some(v) => {
                            lab.set_markup(&format!("<b><span foreground=\"{}\">{}</span></b>",
                                                    estado_color(&v.estado), esc(&estado_corto(&v.estado))));
                            row.set_subtitle(&esc(&tech_sub(tech, v)));
                        }
                        None => {
                            lab.set_markup(&format!("<span foreground=\"{}\">—</span>", tier_color(2)));
                            row.set_subtitle("el script no da veredicto");
                        }
                    }
                }
                for a in &st.avisos {
                    desc.push_str(&format!("\n<span foreground=\"{}\">aviso: {}</span>", tier_color(1), esc(a)));
                }
            }
            Err(e) => {
                self.img_state.set_markup(&format!("<span foreground=\"{}\">—</span>", tier_color(2)));
                self.img_row.set_subtitle(&format!("no se pudo leer el estado: {}", esc(e)));
                self.reboot_row.set_visible(false);
                for (_, row, lab) in &self.techs {
                    row.set_sensitive(false);
                    row.set_subtitle("sin datos");
                    lab.set_text("");
                }
            }
        }
        if !helper(MODEM_IMAGE).exists() {
            desc.push_str(&format!("\nFalta {}: sólo lectura.",
                                   esc(&helper(MODEM_IMAGE).display().to_string())));
        }
        self.group.set_description(Some(&desc));
        *self.last.borrow_mut() = r.ok();
        self.reflect();
    }

    fn begin(&self) {
        self.busy.set(true);
        self.reflect();
    }

    fn end(&self) {
        self.busy.set(false);
        self.reflect();
    }

    fn steps_text(&self) -> String {
        let st = self.steps.borrow();
        st[st.len().saturating_sub(8)..].iter().map(|s| esc(s)).collect::<Vec<_>>().join("\n")
    }

    /// Fila de la operación en curso (o de la última): título en markup y,
    /// debajo, los `paso:` del ayudante.
    fn op_show(&self, title: &str, running: bool) {
        self.op_row.set_title(title);
        self.op_row.set_subtitle(&self.steps_text());
        self.spinner.set_visible(running);
        self.spinner.set_spinning(running);
        self.op_row.set_visible(true);
    }

    fn op_done(&self, r: &ImgFin) {
        match r {
            ImgFin::Ok(m) => self.op_show(&format!("<span foreground=\"#9ece6a\">ok: {}</span>", esc(m)), false),
            ImgFin::Error(e) => self.op_show(&format!("<span foreground=\"{}\">error: {}</span>",
                                                      tier_color(0), esc(e)), false),
            ImgFin::Cancelado => {
                self.steps.borrow_mut().clear();
                self.op_show(&format!("<span foreground=\"{}\">cancelado: sin autorización, no se ha \
                                       escrito nada</span>", tier_color(2)), false);
            }
        }
    }

    /// Una orden que no hacía falta: se explica, no se escribe nada.
    fn op_note(&self, msg: &str) {
        self.steps.borrow_mut().clear();
        self.op_show(&format!("<span foreground=\"#9ece6a\">{}</span>", esc(msg)), false);
        self.end();
    }

    /// Una orden que no sigue: se explica y el interruptor vuelve a su sitio.
    fn fail(&self, msg: &str) {
        self.base.borrow_mut().take();
        self.op_done(&ImgFin::Error(msg.to_string()));
        self.end();
    }

    /// Confirmación o selector cancelados: nada escrito.
    fn cancel(&self) {
        self.base.borrow_mut().take();
        self.end();
    }

    fn on_msg(self: &Rc<Self>, m: SpoofMsg) {
        match m {
            SpoofMsg::Status(Para::Ver, r) => {
                self.status_pending.set(false);
                self.show_status(r);
                self.run_hook();
            }
            SpoofMsg::Status(Para::Activar, r) => self.after_read(true, r),
            SpoofMsg::Status(Para::Desactivar, r) => self.after_read(false, r),
            SpoofMsg::Status(Para::Escribir(w), r) => self.check_and_write(w, r),
            SpoofMsg::Eval(p, Ok(st)) => {
                self.op_row.set_visible(false);
                self.confirm_apply(p, st);
            }
            SpoofMsg::Eval(p, Err(e)) => {
                self.steps.borrow_mut().clear();
                let name = p.file_name().unwrap_or(p.as_os_str()).to_string_lossy().to_string();
                self.fail(&format!("no se pudo evaluar {name}: {e}"));
            }
            SpoofMsg::Paso(p) => {
                self.steps.borrow_mut().push(p);
                self.op_row.set_subtitle(&self.steps_text());
            }
            SpoofMsg::Done(w, r) => {
                if matches!(r, ImgFin::Ok(_)) {
                    self.sw_pos.set(w.activa());
                }
                self.op_done(&r);
                self.end();
                self.refresh();
            }
            SpoofMsg::Reboot(Ok(())) => self.op_show("reiniciando…", true),
            SpoofMsg::Reboot(Err(e)) => {
                self.op_done(&ImgFin::Error(format!("no se pudo reiniciar: {e}")));
                self.end();
            }
        }
    }

    /// Encender o apagar: primero se vuelve a leer md1img_a (after_read).
    fn on_switch(self: &Rc<Self>, on: bool) {
        if self.busy.get() {
            return; // bloqueado durante una orden; end() lo deja en su sitio
        }
        self.begin();
        self.steps.borrow_mut().clear();
        self.op_show(if on { "encender: leyendo la imagen del módem…" }
                     else { "apagar: leyendo la imagen del módem…" }, true);
        self.send(SpoofJob::Status(if on { Para::Activar } else { Para::Desactivar }));
    }

    /// Con el estado recién leído: si ya está como se pide no se escribe nada
    /// (p. ej. lo escribió otra app); si no, a confirmar.
    fn after_read(self: &Rc<Self>, on: bool, r: Result<LppStatus, String>) {
        let fresh = r.clone();
        self.show_status(r);
        let st = match fresh {
            Ok(st) => st,
            Err(e) => return self.fail(&format!("no se pudo leer la imagen del módem: {e}; no se escribe nada")),
        };
        let pend = if st.pendiente {
            format!("; la escribió {} y se aplica al reiniciar", lpp_writer(&st))
        } else {
            String::new()
        };
        match (on, st.falseo) {
            (true, Falseo::Activo) => {
                self.sw_pos.set(true);
                self.op_note(&format!("ya estaba activo: md1img_a ya tiene una imagen que falsea ({}){pend}; \
                                       no se escribe nada", imagen_corta(&st.imagen)));
            }
            (false, Falseo::Desactivado) => {
                self.sw_pos.set(false);
                self.op_note(&format!("ya estaba desactivado: md1img_a no falsea ({}){pend}; \
                                       no se escribe nada", imagen_corta(&st.imagen)));
            }
            (true, _) => {
                *self.base.borrow_mut() = Some(st);
                self.choose_image();
            }
            // activo, o una imagen que no se reconoce: se pregunta
            (false, _) => {
                *self.base.borrow_mut() = Some(st.clone());
                self.op_row.set_visible(false);
                self.confirm_disable(&st);
            }
        }
    }

    /// La imagen que falsea: la de la home si está; si no, se elige.
    fn choose_image(self: &Rc<Self>) {
        let def = PathBuf::from(home()).join(PATCHED_IMG);
        if def.is_file() {
            self.evaluate(def);
        } else {
            self.op_row.set_visible(false);
            self.pick_image();
        }
    }

    /// GtkFileDialog necesita la feature v4_10 de gtk4 (no está en
    /// Cargo.toml); FileChooserNative es lo que usa por dentro y va por el
    /// portal igual.
    fn pick_image(self: &Rc<Self>) {
        let parent = self.page.root().and_downcast::<gtk::Window>();
        let fc = gtk::FileChooserNative::new(Some("Imagen del módem parcheada"), parent.as_ref(),
                                             gtk::FileChooserAction::Open, Some("Elegir"),
                                             Some("Cancelar"));
        fc.set_modal(true);
        let img = gtk::FileFilter::new();
        img.set_name(Some("Imágenes md1img (*.img)"));
        img.add_pattern("*.img");
        fc.add_filter(&img);
        let all = gtk::FileFilter::new();
        all.set_name(Some("Todos los ficheros"));
        all.add_pattern("*");
        fc.add_filter(&all);
        let _ = fc.set_current_folder(Some(&gtk::gio::File::for_path(home())));
        let s = self.clone();
        fc.connect_response(move |d, resp| {
            let path = if resp == gtk::ResponseType::Accept {
                d.file().and_then(|f| f.path())
            } else {
                None
            };
            s.chooser.borrow_mut().take();
            match path {
                Some(p) => s.evaluate(p),
                None => s.cancel(),
            }
        });
        fc.show();
        *self.chooser.borrow_mut() = Some(fc);
    }

    /// Qué hace la imagen elegida, antes de escribirla: el mismo script sobre
    /// el fichero, sin privilegios.
    fn evaluate(self: &Rc<Self>, p: PathBuf) {
        // `apply` necesita ruta absoluta: pkexec cambia a la home de root
        let p = fs::canonicalize(&p).unwrap_or(p);
        self.steps.borrow_mut().clear();
        self.op_show(&format!("evaluando {}…", esc(&p.display().to_string())), true);
        self.send(SpoofJob::Eval(p));
    }

    /// «Ahora en md1img_a: …» del estado en que se basa la confirmación.
    fn base_text(&self) -> String {
        let b = self.base.borrow();
        let Some(b) = b.as_ref() else { return String::new() };
        let mut t = format!("<b>Ahora</b> en md1img_a: {} ({})", esc(lpp_image_state(b).0),
                            esc(&imagen_corta(&b.imagen)));
        if b.pendiente {
            t.push_str(&format!(", pendiente de reinicio, escrita por {}", esc(&lpp_writer(b))));
        }
        t.push('.');
        t
    }

    fn confirm_apply(self: &Rc<Self>, p: PathBuf, st: LppStatus) {
        let name = p.file_name().map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| p.display().to_string());
        let mut body = format!(
            "{}\n\nSe escribirá <b>{}</b> en md1img_a; el cambio se aplica al reiniciar.\n\n\
             <b>Qué hace esta imagen</b> ({}):",
            self.base_text(), esc(&name), esc(&imagen_corta(&st.imagen)));
        for (tech, title) in LPP_TECHS {
            if let Some(v) = st.veredicto(tech) {
                body.push_str(&format!(
                    "\n• {}: <span foreground=\"{}\"><b>{}</b></span>, {}",
                    esc(title), estado_color(&v.estado), esc(&estado_corto(&v.estado)),
                    esc(&tech_sub(tech, v))));
            }
        }
        let off: &[&str] = match st.falseo {
            Falseo::Activo => &[],
            Falseo::Desconocido => {
                body.push_str(&format!("\n\n<span foreground=\"{}\">No se reconoce esta imagen: \
                    comprueba arriba qué hace antes de escribirla.</span>", tier_color(1)));
                &[]
            }
            Falseo::Desactivado => {
                body.push_str(&format!("\n\n<span foreground=\"{}\">Esta imagen no falsea la \
                    posición (es la de serie o no lleva los parches): elige otra.</span>",
                    tier_color(1)));
                &["apply"]
            }
        };
        let s = self.clone();
        spoof_confirm(&self.page, "¿Activar el falseo LPP?", &body, &[
            ("cancel", "Cancelar", adw::ResponseAppearance::Default),
            ("other", "Otra imagen…", adw::ResponseAppearance::Default),
            ("apply", "Escribir imagen", adw::ResponseAppearance::Destructive),
        ], off, move |id| match id {
            "apply" => s.recheck(Escritura::Apply(p.clone())),
            "other" => s.pick_image(),
            _ => s.cancel(),
        });
    }

    fn confirm_disable(self: &Rc<Self>, st: &LppStatus) {
        let aviso = if st.falseo == Falseo::Activo {
            String::new()
        } else {
            format!("\n\n<span foreground=\"{}\">No se reconoce la imagen de md1img_a: no se sabe \
                     si falsea.</span>", tier_color(1))
        };
        let body = format!(
            "{}{aviso}\n\nSe escribirá en md1img_a la imagen de serie del sistema (paquete \
             krypton-modem-image). Pide la contraseña de administrador.\n\n\
             El módem sigue con la imagen actual hasta que reinicies.", self.base_text());
        let s = self.clone();
        spoof_confirm(&self.page, "¿Desactivar el falseo LPP?", &body, &[
            ("cancel", "Cancelar", adw::ResponseAppearance::Default),
            ("stock", "Desactivar", adw::ResponseAppearance::Suggested),
        ], &[], move |id| match id {
            "stock" => s.recheck(Escritura::Stock),
            _ => s.cancel(),
        });
    }

    /// Confirmado: otra lectura justo antes de escribir (check_and_write).
    fn recheck(self: &Rc<Self>, w: Escritura) {
        self.steps.borrow_mut().clear();
        self.op_show("comprobando que la imagen del módem no ha cambiado…", true);
        self.send(SpoofJob::Status(Para::Escribir(w)));
    }

    /// Sólo se escribe si md1img_a sigue como cuando se confirmó (misma
    /// imagen, mismo falseo, mismo reinicio pendiente); si no, se enseña el
    /// estado nuevo y no se toca nada.
    fn check_and_write(self: &Rc<Self>, w: Escritura, r: Result<LppStatus, String>) {
        let base = self.base.borrow_mut().take();
        let fresh = r.clone();
        self.show_status(r);
        let (antes, ahora) = match (base, fresh) {
            (_, Err(e)) => return self.fail(&format!(
                "no se pudo volver a leer la imagen del módem antes de escribir: {e}; no se escribe nada")),
            (None, Ok(_)) => return self.fail("no hay un estado confirmado; no se escribe nada"),
            (Some(b), Ok(a)) => (b, a),
        };
        let cambios = lpp_cambios(&antes, &ahora);
        if !cambios.is_empty() {
            return self.fail(&format!(
                "la imagen del módem ha cambiado desde que se confirmó ({}): no se escribe nada; \
                 arriba está el estado nuevo, vuelve a intentarlo si hace falta", cambios.join("; ")));
        }
        let title = match &w {
            Escritura::Stock => "escribiendo la imagen de serie…".to_string(),
            Escritura::Apply(p) => format!("escribiendo {}…", esc(&p.file_name()
                .unwrap_or(p.as_os_str()).to_string_lossy())),
        };
        self.write(w, &title, ahora.sha().to_string());
    }

    fn write(self: &Rc<Self>, w: Escritura, title: &str, si_es: String) {
        self.steps.borrow_mut().clear();
        self.op_show(title, true);
        // hasta el primer `paso:` (lo sustituye)
        self.op_row.set_subtitle("esperando la contraseña de administrador…");
        self.send(SpoofJob::Write(w, si_es));
    }

    fn ask_reboot(self: &Rc<Self>) {
        self.begin();
        let s = self.clone();
        spoof_confirm(&self.page, "¿Reiniciar ahora?",
            "Se cerrarán todas las aplicaciones. El módem arrancará con la imagen que hay \
             ahora en md1img_a.", &[
            ("cancel", "Cancelar", adw::ResponseAppearance::Default),
            ("reboot", "Reiniciar", adw::ResponseAppearance::Destructive),
        ], &[], move |id| match id {
            "reboot" => {
                s.steps.borrow_mut().clear();
                s.op_show("reiniciando…", true);
                s.send(SpoofJob::Reboot);
            }
            _ => s.end(),
        });
    }

    /// Gancho de pruebas: FMD_SPOOF=on|off|reboot hace lo mismo que tocar el
    /// interruptor o el botón, tras el primer estado («off» con el interruptor
    /// ya apagado lanza la misma orden que apagarlo).
    fn run_hook(self: &Rc<Self>) {
        if self.hook_done.replace(true) {
            return;
        }
        match std::env::var("FMD_SPOOF").as_deref() {
            Ok("on") => self.sw.set_active(true),
            Ok("off") if self.sw.is_active() => self.sw.set_active(false),
            Ok("off") => self.on_switch(false),
            Ok("reboot") => self.ask_reboot(),
            _ => {}
        }
    }
}

// ---------------------------------------------------------------- diálogo de detalle
/// AdwDialog: en pantalla estrecha sale como hoja inferior, en ancha como
/// diálogo flotante; la cabecera trae el botón de cerrar.
fn show_detail(parent: &ApplicationWindow, e: &Entry) -> adw::Dialog {
    let w = adw::Dialog::new();
    w.set_title(&label(&e.name));
    w.set_content_width(430);
    w.set_content_height(640);

    let root = GBox::new(gtk::Orientation::Vertical, 8);
    root.set_margin_top(12);
    root.set_margin_bottom(12);
    root.set_margin_start(12);
    root.set_margin_end(12);

    let head = Label::new(None);
    head.set_markup(&format!(
        "<span foreground=\"{}\" weight=\"bold\">{:<4}</span> <b>{}</b>",
        tier_color(match e.severity {
            Severity::Error => 0,
            Severity::Warn => 1,
            Severity::Info => 2,
        }),
        e.family, e.name
    ));
    head.set_xalign(0.0);
    head.set_wrap(true);
    head.set_selectable(true);
    root.append(&head);

    let sub = Label::new(None);
    sub.set_markup(&format!(
        "<span foreground=\"#565f89\">{} · {} · {} bytes · offset {}</span>",
        e.stamp, if e.count > 1 { format!("repetido x{}", e.count) } else { "1 vez".into() },
        e.len, e.offset
    ));
    sub.set_xalign(0.0);
    sub.add_css_class("caption");
    root.append(&sub);

    let grid = Grid::new();
    grid.set_row_spacing(4);
    grid.set_column_spacing(12);
    let fields: Vec<(&str, String)> = vec![
        ("Trace ID", e.id.map(|i| format!("0x{i:08X}")).unwrap_or_else(|| "—".into())),
        ("Familia", e.family.to_string()),
        ("Severidad", match e.severity {
            Severity::Error => "error".into(),
            Severity::Warn => "aviso".into(),
            Severity::Info => "info".into(),
        }),
        ("Descripción", furimodem::describe(&e.name).unwrap_or("—").to_string()),
        ("Hora", e.stamp.clone()),
        ("Longitud", format!("{} bytes", e.len)),
        ("Repeticiones", e.count.to_string()),
    ];
    for (i, (k, v)) in fields.iter().enumerate() {
        let kl = Label::new(None);
        kl.set_markup(&format!("<span foreground=\"#565f89\">{k}</span>"));
        kl.set_xalign(0.0);
        let vl = Label::new(Some(v));
        vl.set_xalign(0.0);
        vl.set_selectable(true);
        vl.set_wrap(true);
        grid.attach(&kl, 0, i as i32, 1, 1);
        grid.attach(&vl, 1, i as i32, 1, 1);
    }
    root.append(&grid);

    // Argumentos tal cual (lo que se pudo extraer como texto)
    if !e.text.trim().is_empty() {
        let t = Label::new(None);
        t.set_markup(&format!("<b>Texto</b>\n<span foreground=\"#a9b1d6\">{}</span>",
                              e.text.replace('&', "&amp;").replace('<', "&lt;")));
        t.set_xalign(0.0);
        t.set_wrap(true);
        t.set_selectable(true);
        root.append(&t);
    }

    let hex_head = Label::new(None);
    hex_head.set_markup(&format!("<b>Hex crudo</b> <span foreground=\"#565f89\">({} bytes{})</span>",
        e.len, if e.len > e.payload.len() { ", recortado" } else { "" }));
    hex_head.set_xalign(0.0);
    root.append(&hex_head);

    let tv = TextView::new();
    tv.set_editable(false);
    tv.set_monospace(true);
    tv.add_css_class("hexview");
    tv.buffer().set_text(&hex_dump(&e.payload));
    let swin = ScrolledWindow::new();
    swin.set_vexpand(true);
    swin.set_child(Some(&tv));
    root.append(&swin);

    let tv = adw::ToolbarView::new();
    tv.add_top_bar(&HeaderBar::new());
    tv.set_content(Some(&root));
    w.set_child(Some(&tv));
    w.present(Some(parent));
    w
}

// ---------------------------------------------------------------- main
// ---------------------------------------------------------------- Log: subida de ficheros
/// Cómo se sube un fichero.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum How {
    Ssh,
    S3,
}

impl How {
    fn name(self) -> &'static str {
        match self {
            How::Ssh => "SSH",
            How::S3 => "S3",
        }
    }
}

/// Mensajes del hilo de subida al bucle de GTK.
enum Upd {
    Begin { n: usize, how: How },
    File { i: usize, n: usize, name: String },
    Pct(f64),
    Detail(String),
    Done { name: String, ok: bool, msg: String },
    End(String),
}

/// Un fichero de log listado (del módem o de la app).
struct LogFile {
    path: PathBuf,
    size: u64,
    mtime: u64,
    /// `true` = log de la app (~/furimodem-debug/logs), `false` = del módem.
    app: bool,
}

/// Logs del módem (`.muxz` de cada sesión) y de la app, de más nuevo a más
/// viejo.
fn log_files() -> Vec<LogFile> {
    let mut v: Vec<LogFile> = Vec::new();
    for ses in mdlog::sessions() {
        let files: Vec<PathBuf> = fs::read_dir(&ses).ok().into_iter().flatten().flatten()
            .map(|e| e.path())
            .filter(|p| {
                let n = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                n.ends_with(".muxz") || n.ends_with(".muxz.tmp")
            })
            .collect();
        for p in files {
            if let Ok(m) = fs::metadata(&p) {
                v.push(LogFile { path: p, size: m.len(), mtime: logcfg::mtime_epoch(&m), app: false });
            }
        }
    }
    for e in fs::read_dir(out_dir()).ok().into_iter().flatten().flatten() {
        let p = e.path();
        if let Ok(m) = fs::metadata(&p) {
            if m.is_file() {
                v.push(LogFile { path: p, size: m.len(), mtime: logcfg::mtime_epoch(&m), app: true });
            }
        }
    }
    v.sort_by_key(|f| std::cmp::Reverse(f.mtime));
    v.dedup_by(|a, b| a.path == b.path);
    v
}

/// Prefijo de S3 para ahora: `<prefijo>/<año>/<mes>` (sin barras dobles).
fn s3_prefix_now(cfg: &logcfg::Cfg) -> String {
    let base = cfg.s3_prefix().trim_matches('/').to_string();
    let mes = logcfg::s3_month_dir(logcfg::now_epoch());
    if base.is_empty() { mes } else { format!("{base}/{mes}") }
}

/// Sube con el ayudante `s3put.py` (Python de stdlib, ver scripts/s3put.py).
/// `on_line` recibe el stderr del ayudante (`progress NN`, notas).
fn s3_upload(cfg: &logcfg::Cfg, file: &Path,
             on_line: &mut dyn FnMut(&str)) -> Result<(String, String), String> {
    use std::io::{BufRead as _, BufReader};
    let helper = logcfg::helper().ok_or_else(|| format!(
        "no encuentro s3put.py; busca en: {}",
        logcfg::helper_candidates().iter()
            .map(|p| p.display().to_string()).collect::<Vec<_>>().join(", ")))?;
    let miss = cfg.s3_missing();
    if !miss.is_empty() {
        return Err(format!("falta {} en {} ([s3])", miss.join(", "), cfg.path.display()));
    }
    let prefix = s3_prefix_now(cfg);
    let mut c = Command::new("python3");
    c.arg(&helper)
        .arg("--config").arg(&cfg.path)
        .arg("--file").arg(file)
        .arg("--prefix").arg(&prefix)
        .stdout(Stdio::piped()).stderr(Stdio::piped()).stdin(Stdio::null());
    let mut child = c.spawn().map_err(|e| format!("no se puede ejecutar python3: {e}"))?;
    let errp = child.stderr.take();
    let outp = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut v: Vec<String> = Vec::new();
        if let Some(s) = errp {
            for line in BufReader::new(s).lines().map_while(Result::ok) {
                v.push(line);
            }
        }
        v
    });
    let mut out = String::new();
    if let Some(mut s) = outp {
        let _ = s.read_to_string(&mut out);
    }
    let st = child.wait().map_err(|e| format!("esperando a python3: {e}"))?;
    let lines = reader.join().unwrap_or_default();
    for l in &lines {
        on_line(l);
    }
    if !st.success() {
        let err = lines.iter().rev().find(|l| l.starts_with("error "))
            .cloned()
            .unwrap_or_else(|| format!("s3put.py salió con {st}"));
        return Err(err.trim_start_matches("error ").to_string());
    }
    let mut kv: HashMap<String, String> = HashMap::new();
    for l in out.lines() {
        if let Some((k, v)) = l.split_once(' ') {
            kv.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    let key = kv.get("key").cloned().unwrap_or_default();
    if kv.get("ok").map(|v| v == "true").unwrap_or(false) && !key.is_empty() {
        let verify = kv.get("verify").cloned().unwrap_or_default();
        let bytes = kv.get("bytes").cloned().unwrap_or_default();
        let dest = format!("s3://{}/{}", cfg.s3_bucket(), key);
        Ok((format!("{dest} ({bytes} B, {verify})"), key))
    } else {
        Err(format!("respuesta inesperada de s3put.py: {}", out.lines().next().unwrap_or("")))
    }
}

/// Comprueba las credenciales de S3 listando el prefijo.
fn s3_check(cfg: &logcfg::Cfg) -> Result<String, String> {
    let helper = logcfg::helper().ok_or_else(|| "no encuentro s3put.py".to_string())?;
    let miss = cfg.s3_missing();
    if !miss.is_empty() {
        return Err(format!("falta {} en {} ([s3])", miss.join(", "), cfg.path.display()));
    }
    let out = Command::new("python3")
        .arg(&helper).arg("--config").arg(&cfg.path).arg("--check")
        .output().map_err(|e| format!("no se puede ejecutar python3: {e}"))?;
    if out.status.success() {
        let s = String::from_utf8_lossy(&out.stdout);
        let mut kv: HashMap<String, String> = HashMap::new();
        for l in s.lines() {
            if let Some((k, v)) = l.split_once(' ') { kv.insert(k.into(), v.trim().into()); }
        }
        Ok(format!("OK · {} · {} · {} objeto(s) en el prefijo",
                   kv.get("endpoint").cloned().unwrap_or_default(),
                   kv.get("region").cloned().unwrap_or_default(),
                   kv.get("objects_in_prefix").cloned().unwrap_or_default()))
    } else {
        let e = String::from_utf8_lossy(&out.stderr);
        Err(e.lines().find(|l| l.starts_with("error ")).unwrap_or("falló").trim_start_matches("error ").to_string())
    }
}

/// Hilo de subida: recorre los ficheros, sube, y apunta en el índice lo que
/// fue bien (el índice es lo que habilita el borrado local).
fn upload_worker(utx: Sender<Upd>, files: Vec<PathBuf>, how: How) {
    let cfg = match logcfg::load() {
        Ok(c) => c,
        Err(e) => {
            let _ = utx.send(Upd::End(format!("configuración: {e}")));
            return;
        }
    };
    let n = files.len();
    let _ = utx.send(Upd::Begin { n, how });
    let (mut bien, mut mal) = (0usize, 0usize);
    for (i, f) in files.iter().enumerate() {
        let name = f.file_name().map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| f.display().to_string());
        let _ = utx.send(Upd::File { i: i + 1, n, name: name.clone() });
        let mtime = fs::metadata(f).map(|m| logcfg::mtime_epoch(&m)).unwrap_or(0);
        let size = fs::metadata(f).map(|m| m.len()).unwrap_or(0);
        let mut last_pct = -1.0f64;
        let mut cb = |line: &str| {
            if let Some(p) = logcfg::parse_percent(line) {
                let p = p as f64;
                if (p - last_pct).abs() >= 0.01 {
                    last_pct = p;
                    let _ = utx.send(Upd::Pct(p));
                }
                return;
            }
            let t = line.trim();
            if !t.is_empty() {
                let _ = utx.send(Upd::Detail(t.to_string()));
            }
        };
        match how {
            How::Ssh => match logcfg::ssh_upload(&cfg, f, &mut cb) {
                Ok(desc) => {
                    bien += 1;
                    println!("[subida] OK {name}: {desc}");
                    let _ = logcfg::index_record(&logcfg::Upload {
                        path: f.to_string_lossy().to_string(),
                        method: "ssh".into(),
                        epoch: logcfg::now_epoch(),
                        dest: cfg.ssh_remote(),
                        bytes: size,
                        mtime,
                    });
                    let _ = utx.send(Upd::Done { name, ok: true, msg: desc });
                }
                Err(e) => {
                    mal += 1;
                    println!("[subida] FALLA {name}: {e}");
                    let _ = utx.send(Upd::Done { name, ok: false, msg: e });
                }
            },
            How::S3 => match s3_upload(&cfg, f, &mut cb) {
                Ok((desc, key)) => {
                    bien += 1;
                    println!("[subida] OK {name}: {desc}");
                    let _ = logcfg::index_record(&logcfg::Upload {
                        path: f.to_string_lossy().to_string(),
                        method: "s3".into(),
                        epoch: logcfg::now_epoch(),
                        dest: format!("s3://{}/{}", cfg.s3_bucket(), key),
                        bytes: size,
                        mtime,
                    });
                    let _ = utx.send(Upd::Done { name, ok: true, msg: desc });
                }
                Err(e) => {
                    mal += 1;
                    let _ = utx.send(Upd::Done { name, ok: false, msg: e });
                }
            },
        }
    }
    let txt = if mal == 0 {
        format!("{} fichero(s) subido(s) por {}", bien, how.name())
    } else {
        format!("{} subido(s), {} con error, por {}", bien, mal, how.name())
    };
    // traza para las pruebas sin pantalla (FMD_UPLOAD)
    println!("[subida] {txt}");
    let _ = std::io::stdout().flush();
    let _ = utx.send(Upd::End(txt));
}

/// Pestaña Log: subpestaña «Subir» (listado, subida, limpieza) y «Volcar».
/// Devuelve el Notebook y los widgets del volcado, que se cablean fuera.
fn build_log_tab() -> (gtk::Notebook, GtkEntry, Button, TextView) {
    let nb = gtk::Notebook::new();
    nb.set_vexpand(true);

    // ================= subpestaña Subir
    let mgmt = GBox::new(gtk::Orientation::Vertical, 6);
    mgmt.set_margin_top(6);
    mgmt.set_margin_bottom(6);
    mgmt.set_margin_start(6);
    mgmt.set_margin_end(6);

    // ---- accesos (config)
    let g_acc = PreferencesGroup::new();
    g_acc.set_title("Accesos");
    g_acc.set_description(Some(CONF_DESC));
    let cfg_sub = Label::new(None);
    cfg_sub.add_css_class("caption");
    cfg_sub.add_css_class("dim");
    cfg_sub.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
    cfg_sub.set_max_width_chars(34);
    cfg_sub.set_xalign(0.0);
    let cfg_row = ActionRow::new();
    cfg_row.set_title("Fichero de accesos");
    cfg_row.add_prefix(&cfg_sub);
    let open_cfg = Button::with_label("Abrir");
    open_cfg.set_valign(gtk::Align::Center);
    open_cfg.set_tooltip_text(Some("abrir ~/.mtk-debug-log-pass en el editor"));
    cfg_row.add_suffix(&open_cfg);
    g_acc.add(&cfg_row);

    let ssh_sub = Label::new(None);
    ssh_sub.add_css_class("caption");
    ssh_sub.add_css_class("dim");
    ssh_sub.set_xalign(0.0);
    ssh_sub.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
    ssh_sub.set_max_width_chars(34);
    let ssh_row = ActionRow::new();
    ssh_row.set_title("SSH");
    ssh_row.add_prefix(&ssh_sub);
    let test_ssh = Button::with_label("Probar");
    test_ssh.set_valign(gtk::Align::Center);
    ssh_row.add_suffix(&test_ssh);
    g_acc.add(&ssh_row);

    let s3_sub = Label::new(None);
    s3_sub.add_css_class("caption");
    s3_sub.add_css_class("dim");
    s3_sub.set_xalign(0.0);
    s3_sub.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
    s3_sub.set_max_width_chars(34);
    let s3_row = ActionRow::new();
    s3_row.set_title("S3");
    s3_row.add_prefix(&s3_sub);
    let test_s3 = Button::with_label("Probar");
    test_s3.set_valign(gtk::Align::Center);
    s3_row.add_suffix(&test_s3);
    g_acc.add(&s3_row);
    mgmt.append(&g_acc);

    // ---- barra de acciones
    let bar = GBox::new(gtk::Orientation::Horizontal, 6);
    let up_ssh = Button::with_label("Subir SSH");
    let up_s3 = Button::with_label("Subir S3");
    let clean = Button::with_label("Limpiar");
    let refresh_btn = Button::from_icon_name("view-refresh-symbolic");
    refresh_btn.set_tooltip_text(Some("volver a listar"));
    up_ssh.set_tooltip_text(Some("subir los seleccionados por rsync (scp si falla)"));
    up_s3.set_tooltip_text(Some("subir los seleccionados a S3 (s3put.py)"));
    clean.set_tooltip_text(Some("borrar los ficheros ya subidos correctamente"));
    refresh_btn.set_hexpand(false);
    up_ssh.set_hexpand(true);
    up_s3.set_hexpand(true);
    clean.set_hexpand(true);
    bar.append(&refresh_btn);
    bar.append(&up_ssh);
    bar.append(&up_s3);
    bar.append(&clean);
    mgmt.append(&bar);

    // ---- listado
    let list = ListBox::new();
    list.set_selection_mode(gtk::SelectionMode::None);
    list.add_css_class("boxed-list");
    let lwin = ScrolledWindow::new();
    lwin.set_vexpand(true);
    lwin.set_child(Some(&list));
    mgmt.append(&lwin);

    // ---- progreso y estado
    let prog = gtk::ProgressBar::new();
    prog.set_show_text(true);
    prog.set_text(Some(""));
    let status = Label::new(Some(""));
    status.set_wrap(true);
    status.set_xalign(0.0);
    status.add_css_class("caption");
    let det = TextView::new();
    det.set_editable(false);
    det.set_wrap_mode(gtk::WrapMode::WordChar);
    det.add_css_class("hexview");
    let dwin = ScrolledWindow::new();
    dwin.set_child(Some(&det));
    dwin.set_min_content_height(70);
    dwin.set_max_content_height(110);
    dwin.set_vexpand(false);
    mgmt.append(&prog);
    mgmt.append(&status);
    mgmt.append(&dwin);
    nb.append_page(&mgmt, Some(&Label::new(Some("Subir"))));

    // ================= subpestaña Volcar (lo de siempre)
    let dump_page = GBox::new(gtk::Orientation::Vertical, 6);
    let lbar = GBox::new(gtk::Orientation::Horizontal, 6);
    lbar.set_margin_top(6);
    lbar.set_margin_start(6);
    lbar.set_margin_end(6);
    let entry = GtkEntry::new();
    entry.set_placeholder_text(Some("~/l2/MDLog1_xxx.muxz"));
    entry.set_hexpand(true);
    let dumpbtn = Button::with_label("Volcar con filtros");
    lbar.append(&entry);
    lbar.append(&dumpbtn);
    dump_page.append(&lbar);
    let logview = TextView::new();
    logview.set_editable(false);
    logview.set_wrap_mode(gtk::WrapMode::None);
    let logwin = ScrolledWindow::new();
    logwin.set_vexpand(true);
    logwin.set_propagate_natural_width(false);
    logwin.set_child(Some(&logview));
    dump_page.append(&logwin);
    nb.append_page(&dump_page, Some(&Label::new(Some("Volcar"))));

    // ================= estado compartido
    let (utx, urx) = channel::<Upd>();
    let busy = Rc::new(Cell::new(false));
    let sel: Rc<RefCell<HashSet<String>>> = Rc::new(RefCell::new(HashSet::new()));
    let refresh_slot: Rc<RefCell<Option<Rc<dyn Fn()>>>> = Rc::new(RefCell::new(None));

    // Mensaje de estado y una línea en el detalle.
    let say = {
        let status = status.clone();
        let det = det.clone();
        Rc::new(move |msg: String| {
            status.set_text(&msg);
            let buf = det.buffer();
            let mut end = buf.end_iter();
            buf.insert(&mut end, &format!("{}\n", msg));
            let n = buf.line_count();
            if n > 200 {
                let mut s = buf.start_iter();
                let mut e = buf.start_iter();
                e.forward_lines(n - 200);
                let _ = buf.delete(&mut s, &mut e);
            }
            det.scroll_to_iter(&mut buf.end_iter(), 0.0, false, 0.0, 0.0);
        })
    };

    // ---- refresco: relee config, índice y lista de ficheros
    let refresh: Rc<dyn Fn()> = {
        // clones propios: si no, el cierre se queda con los originales y luego
        // no se pueden usar fuera (los botones de cada fila los clonan dentro)
        let utx_in = utx.clone();
        let busy_in = busy.clone();
        let slot_in = refresh_slot.clone();
        let cfg_sub = cfg_sub.clone();
        let ssh_sub = ssh_sub.clone();
        let s3_sub = s3_sub.clone();
        let list = list.clone();
        let sel = sel.clone();
        let say = say.clone();
        Rc::new(move || {
            // config (la crea si falta)
            match logcfg::ensure_config() {
                Ok((p, creado)) => {
                    let mut txt = p.display().to_string();
                    if creado {
                        txt.push_str(" · creado");
                    }
                    if let Some(w) = logcfg::permissions_warning(&p) {
                        txt.push_str(" · ");
                        txt.push_str(&w);
                    }
                    cfg_sub.set_text(&txt);
                }
                Err(e) => cfg_sub.set_text(&format!("no se puede crear: {e}")),
            }
            let cfg = logcfg::load().unwrap_or_default();
            let sh = cfg.ssh_missing();
            ssh_sub.set_text(&if sh.is_empty() {
                cfg.ssh_remote()
            } else {
                format!("falta {}", sh.join(", "))
            });
            let sm = cfg.s3_missing();
            let s3txt = format!("s3://{}/{}", cfg.s3_bucket(), cfg.s3_prefix().trim_matches('/'));
            s3_sub.set_text(&if sm.is_empty() {
                format!("{s3txt} · {}", if cfg.s3_endpoint().is_empty() {
                    format!("AWS {}", cfg.s3_region())
                } else {
                    cfg.s3_endpoint()
                })
            } else {
                format!("falta {}", sm.join(", "))
            });

            // lista
            let idx = logcfg::index_load();
            let files = log_files();
            while let Some(ch) = list.first_child() {
                list.remove(&ch);
            }
            if files.is_empty() {
                let row = ActionRow::new();
                row.set_title("No hay logs");
                row.set_subtitle("ni del módem (/data/mdlog/…) ni de la app (~/furimodem-debug/logs)");
                list.append(&row);
            }
            for f in files {
                let path_s = f.path.to_string_lossy().to_string();
                let row = ActionRow::new();
                let name = f.path.file_name().map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| path_s.clone());
                row.set_title(&name);
                let mut sub = format!("{} · {}", logcfg::human(f.size), logcfg::stamp(f.mtime));
                match logcfg::uploaded(&idx, &path_s, f.mtime) {
                    Some(u) => sub.push_str(&format!(" · subido {} {}", u.method.to_uppercase(),
                                                     human_age(logcfg::now_epoch().saturating_sub(u.epoch) as f64))),
                    None => sub.push_str(" · sin subir"),
                }
                if !f.app {
                    sub.push_str(" · módem");
                }
                row.set_subtitle(&sub);
                row.set_subtitle_lines(0);
                row.set_tooltip_text(Some(&path_s));

                let chk = gtk::CheckButton::new();
                chk.set_valign(gtk::Align::Center);
                chk.set_active(sel.borrow().contains(&path_s));
                chk.set_tooltip_text(Some("seleccionar"));
                {
                    let sel2 = sel.clone();
                    let p2 = path_s.clone();
                    chk.connect_toggled(move |c| {
                        if c.is_active() {
                            sel2.borrow_mut().insert(p2.clone());
                        } else {
                            sel2.borrow_mut().remove(&p2);
                        }
                    });
                }
                row.add_prefix(&chk);

                // marcas por método
                for how in [How::Ssh, How::S3] {
                    let done = logcfg::uploaded_by(&idx, &path_s, match how {
                        How::Ssh => "ssh",
                        How::S3 => "s3",
                    }, f.mtime).is_some();
                    let l = Label::new(Some(if done { how.name() } else { "" }));
                    l.add_css_class("caption");
                    l.add_css_class("dim");
                    if done {
                        l.set_tooltip_text(Some("ya subido por este método"));
                    }
                    row.add_suffix(&l);
                }

                let b_ssh = Button::with_label("SSH");
                b_ssh.set_valign(gtk::Align::Center);
                b_ssh.set_tooltip_text(Some("subir este fichero por SSH"));
                let b_s3 = Button::with_label("S3");
                b_s3.set_valign(gtk::Align::Center);
                b_s3.set_tooltip_text(Some("subir este fichero a S3"));
                let b_del = Button::from_icon_name("user-trash-symbolic");
                b_del.set_valign(gtk::Align::Center);
                let subido = logcfg::uploaded(&idx, &path_s, f.mtime).is_some();
                b_del.set_sensitive(subido);
                b_del.set_tooltip_text(Some(if subido {
                    "borrar en local (ya está subido)"
                } else {
                    "sólo se puede borrar después de subirlo"
                }));
                {
                    let utx = utx_in.clone();
                    let busy = busy_in.clone();
                    let say = say.clone();
                    let p = f.path.clone();
                    b_ssh.connect_clicked(move |_| {
                        if busy.get() {
                            say("ya hay una subida en marcha".into());
                            return;
                        }
                        busy.set(true);
                        let utx2 = utx.clone();
                        let p = p.clone();
                        std::thread::spawn(move || upload_worker(utx2, vec![p], How::Ssh));
                    });
                }
                {
                    let utx = utx_in.clone();
                    let busy = busy_in.clone();
                    let say = say.clone();
                    let p = f.path.clone();
                    b_s3.connect_clicked(move |_| {
                        if busy.get() {
                            say("ya hay una subida en marcha".into());
                            return;
                        }
                        busy.set(true);
                        let utx2 = utx.clone();
                        let p = p.clone();
                        std::thread::spawn(move || upload_worker(utx2, vec![p], How::S3));
                    });
                }
                {
                    let p = f.path.clone();
                    let slot = slot_in.clone();
                    let say = say.clone();
                    let idx_state = subido;
                    let size = f.size;
                    b_del.connect_clicked(move |btn| {
                        if !idx_state {
                            say("no se borra: no hay subida correcta de este fichero".into());
                            return;
                        }
                        let ok = fs::remove_file(&p).is_ok();
                        if ok {
                            logcfg::index_forget(&p.to_string_lossy());
                            // sesión del módem que se queda vacía: fuera
                            if let Some(dir) = p.parent() {
                                let vacio = fs::read_dir(dir).map(|mut d| d.next().is_none()).unwrap_or(false);
                                if vacio && dir.to_string_lossy().contains("mdlog") {
                                    let _ = fs::remove_dir_all(dir);
                                }
                            }
                            say(format!("borrado {} ({})", p.display(), logcfg::human(size)));
                        } else {
                            say(format!("no se puede borrar {}", p.display()));
                        }
                        let _ = btn;
                        if let Some(f) = slot.borrow().clone() {
                            f();
                        }
                    });
                }
                row.add_suffix(&b_ssh);
                row.add_suffix(&b_s3);
                row.add_suffix(&b_del);
                list.append(&row);
            }
        })
    };
    *refresh_slot.borrow_mut() = Some(refresh.clone());
    refresh();

    // ---- mensajes del hilo de subida
    {
        let prog = prog.clone();
        let status = status.clone();
        let det = det.clone();
        let busy = busy.clone();
        let refresh_slot = refresh_slot.clone();
        glib::timeout_add_local(Duration::from_millis(150), move || {
            while let Ok(u) = urx.try_recv() {
                match u {
                    Upd::Begin { n, how } => {
                        prog.set_fraction(0.0);
                        prog.set_text(Some(&format!("0/{n} · {}", how.name())));
                        status.set_text(&format!("subiendo {n} fichero(s) por {}…", how.name()));
                    }
                    Upd::File { i, n, name } => {
                        prog.set_fraction(0.0);
                        prog.set_text(Some(&format!("{i}/{n}")));
                        status.set_text(&format!("{i}/{n} · {name}"));
                    }
                    Upd::Pct(p) => {
                        prog.set_fraction(p);
                    }
                    Upd::Detail(t) => {
                        let buf = det.buffer();
                        let mut end = buf.end_iter();
                        buf.insert(&mut end, &format!("{t}\n"));
                    }
                    Upd::Done { name, ok, msg } => {
                        let buf = det.buffer();
                        let mut end = buf.end_iter();
                        buf.insert(&mut end, &format!("{} {name}: {msg}\n", if ok { "✓" } else { "✗" }));
                        det.scroll_to_iter(&mut buf.end_iter(), 0.0, false, 0.0, 0.0);
                    }
                    Upd::End(txt) => {
                        busy.set(false);
                        prog.set_fraction(1.0);
                        prog.set_text(Some(""));
                        status.set_text(&txt);
                        if let Some(f) = refresh_slot.borrow().clone() {
                            f();
                        }
                    }
                }
            }
            glib::ControlFlow::Continue
        });
    }

    // ---- botones de la barra
    {
        let slot = refresh_slot.clone();
        refresh_btn.connect_clicked(move |_| {
            if let Some(f) = slot.borrow().clone() {
                f();
            }
        });
    }
    for (btn, how) in [(up_ssh.clone(), How::Ssh), (up_s3.clone(), How::S3)] {
        let utx = utx.clone();
        let busy = busy.clone();
        let sel = sel.clone();
        let say = say.clone();
        btn.connect_clicked(move |_| {
            if busy.get() {
                say("ya hay una subida en marcha".into());
                return;
            }
            let elegidos: Vec<PathBuf> = sel.borrow().iter().map(PathBuf::from).collect();
            let files: Vec<PathBuf> = if elegidos.is_empty() {
                log_files().into_iter().map(|f| f.path).collect()
            } else {
                elegidos
            };
            if files.is_empty() {
                say("no hay ficheros que subir".into());
                return;
            }
            busy.set(true);
            let utx2 = utx.clone();
            std::thread::spawn(move || upload_worker(utx2, files, how));
        });
    }
    {
        let busy = busy.clone();
        let say = say.clone();
        let slot = refresh_slot.clone();
        clean.connect_clicked(move |btn| {
            if busy.get() {
                say("hay una subida en marcha".into());
                return;
            }
            let idx = logcfg::index_load();
            let listos: Vec<LogFile> = log_files().into_iter()
                .filter(|f| logcfg::uploaded(&idx, &f.path.to_string_lossy(), f.mtime).is_some())
                .collect();
            if listos.is_empty() {
                say("nada que limpiar: ningún fichero tiene subida correcta".into());
                return;
            }
            let bytes: u64 = listos.iter().map(|f| f.size).sum();
            let btn = btn.clone();
            let say2 = say.clone();
            let slot2 = slot.clone();
            let nombres: Vec<String> = listos.iter().map(|f| {
                f.path.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default()
            }).collect();
            spoof_confirm(&btn, &format!("¿Borrar {} fichero(s) en local?", listos.len()),
                          &format!("Ya están subidos ({} en total). Se borran sólo del teléfono, no del destino:\n\n{}",
                                   logcfg::human(bytes), nombres.join("\n")),
                          &[("cancel", "Cancelar", adw::ResponseAppearance::Default),
                            ("del", "Borrar", adw::ResponseAppearance::Destructive)],
                          &[], move |id| {
                if id != "del" {
                    return;
                }
                let (mut n, mut b) = (0usize, 0u64);
                for f in &listos {
                    let ps = f.path.to_string_lossy().to_string();
                    if fs::remove_file(&f.path).is_ok() {
                        logcfg::index_forget(&ps);
                        n += 1;
                        b += f.size;
                        if let Some(dir) = f.path.parent() {
                            let vacio = fs::read_dir(dir).map(|mut d| d.next().is_none()).unwrap_or(false);
                            if vacio && dir.to_string_lossy().contains("mdlog") {
                                let _ = fs::remove_dir_all(dir);
                            }
                        }
                    }
                }
                say2(format!("borrados {n} fichero(s), {} liberados", logcfg::human(b)));
                if let Some(f) = slot2.borrow().clone() {
                    f();
                }
            });
        });
    }

    // ---- abrir el config y probar accesos
    {
        let say = say.clone();
        open_cfg.connect_clicked(move |_| {
            let p = match logcfg::ensure_config() {
                Ok((p, _)) => p,
                Err(e) => {
                    say(format!("no se puede crear el config: {e}"));
                    return;
                }
            };
            let uri = format!("file://{}", p.display());
            if gtk::gio::AppInfo::launch_default_for_uri(&uri, None::<&gtk::gio::AppLaunchContext>).is_err() {
                say(format!("edita a mano: {} (chmod 600)", p.display()));
            }
        });
    }
    {
        let say = say.clone();
        let slot = refresh_slot.clone();
        test_ssh.connect_clicked(move |btn| {
            btn.set_sensitive(false);
            say("probando SSH…".into());
            let (tx, rx) = channel::<String>();
            std::thread::spawn(move || {
                let r = match logcfg::load() {
                    Ok(c) => match logcfg::ssh_mkdir(&c) {
                        Ok(()) => Ok(format!("SSH OK · {} (mkdir -p hecho)", c.ssh_remote())),
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                };
                let _ = tx.send(match r {
                    Ok(m) => m,
                    Err(e) => format!("SSH FALLA · {e}"),
                });
            });
            let say2 = say.clone();
            let slot2 = slot.clone();
            let btn = btn.clone();
            glib::timeout_add_local(Duration::from_millis(200), move || {
                match rx.try_recv() {
                    Ok(m) => {
                        say2(m);
                        btn.set_sensitive(true);
                        let _ = &slot2;
                        glib::ControlFlow::Break
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => glib::ControlFlow::Continue,
                    Err(_) => glib::ControlFlow::Break,
                }
            });
        });
    }
    {
        let say = say.clone();
        test_s3.connect_clicked(move |btn| {
            btn.set_sensitive(false);
            say("probando S3 (listado del prefijo)…".into());
            let (tx, rx) = channel::<String>();
            std::thread::spawn(move || {
                let m = match logcfg::load() {
                    Ok(c) => match s3_check(&c) {
                        Ok(m) => format!("S3 OK · {m}"),
                        Err(e) => format!("S3 FALLA · {e}"),
                    },
                    Err(e) => format!("S3 FALLA · {e}"),
                };
                let _ = tx.send(m);
            });
            let say2 = say.clone();
            let btn = btn.clone();
            glib::timeout_add_local(Duration::from_millis(250), move || {
                match rx.try_recv() {
                    Ok(m) => {
                        say2(m);
                        btn.set_sensitive(true);
                        glib::ControlFlow::Break
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => glib::ControlFlow::Continue,
                    Err(_) => glib::ControlFlow::Break,
                }
            });
        });
    }

    // ---- ganchos de diagnóstico (pruebas sin tocar la pantalla)
    if let Ok(how) = std::env::var("FMD_UPLOAD") {
        let how = if how.eq_ignore_ascii_case("s3") { How::S3 } else { How::Ssh };
        let files: Vec<PathBuf> = match std::env::var("FMD_UPLOAD_FILES") {
            Ok(l) if !l.trim().is_empty() => l.split(':').map(PathBuf::from).collect(),
            _ => log_files().into_iter().map(|f| f.path).collect(),
        };
        let utx2 = utx.clone();
        busy.set(true);
        std::thread::spawn(move || upload_worker(utx2, files, how));
    }
    if std::env::var_os("FMD_CLEAN").is_some() {
        // mismo criterio que el botón Limpiar, sin diálogo
        let idx = logcfg::index_load();
        let listos: Vec<LogFile> = log_files().into_iter()
            .filter(|f| logcfg::uploaded(&idx, &f.path.to_string_lossy(), f.mtime).is_some())
            .collect();
        let mut n = 0;
        for f in &listos {
            let ps = f.path.to_string_lossy().to_string();
            if fs::remove_file(&f.path).is_ok() {
                logcfg::index_forget(&ps);
                n += 1;
                println!("[limpieza] borrado {ps}");
            }
        }
        println!("[limpieza] {} de {} borrados (subidos)", n, listos.len());
        refresh();
    }

    (nb, entry, dumpbtn, logview)
}

fn main() -> glib::ExitCode {
    let app = Application::builder().application_id(APP_ID).build();

    app.connect_startup(|_| {
        // libadwaita rechaza gtk-application-prefer-dark-theme: se pide por
        // AdwStyleManager. Sin expect(): abortar sin display dejaba la app
        // sin ventana y sin mensaje.
        adw::StyleManager::default().set_color_scheme(adw::ColorScheme::ForceDark);
        if let Some(display) = gdk::Display::default() {
            let provider = gtk::CssProvider::new();
            provider.load_from_data(CSS);
            gtk::style_context_add_provider_for_display(
                &display, &provider, gtk::STYLE_PROVIDER_PRIORITY_APPLICATION);
        }
    });

    app.connect_activate(build_ui);
    app.run()
}

fn build_ui(app: &Application) {
    let nb = ViewStack::new();

    let cfg = {
        let mut c = Cfg::load();
        if let Ok(v) = std::env::var("FMD_LEVEL") {
            c.level = v.parse().unwrap_or(0);
        }
        Arc::new(Mutex::new(c))
    };
    let stats = Arc::new(Stats::default());
    let outlog: Arc<Mutex<Option<OutLog>>> = Arc::new(Mutex::new(None));
    let busy = Arc::new(AtomicBool::new(false));
    let (tx, rx): (Sender<Msg>, Receiver<Msg>) = channel();
    let (stx, srx): (Sender<String>, Receiver<String>) = channel();
    let (ltx, lrx): (Sender<String>, Receiver<String>) = channel();
    // historial para reconstruir Vivo al cambiar filtros; entradas pintadas
    // (índice de línea → detalle); marca de la última línea (contador xN)
    let hist: Arc<Mutex<VecDeque<Entry>>> = Arc::new(Mutex::new(VecDeque::new()));
    let entries: Rc<RefCell<VecDeque<Entry>>> = Rc::new(RefCell::new(VecDeque::new()));
    let last_mark: Rc<RefCell<Option<TextMark>>> = Rc::new(RefCell::new(None));

    // ---------------- Debug
    let page_debug = PreferencesPage::new();
    let g_debug = PreferencesGroup::new();
    g_debug.set_title("Módem en modo debug");
    g_debug.set_description(Some("Carga el filtro catcher y arranca el logger del módem"));

    let filter = ComboRow::new();
    filter.set_title("Filtro");
    filter.set_model(Some(&gtk::StringList::new(&[
        "Moderado (L2 completo)", "Sólo LPP", "Todo (muy verboso)"])));
    filter.set_selected(0);
    g_debug.add(&filter);

    let sw = Switch::new();
    sw.set_valign(gtk::Align::Center);
    {
        let row = ActionRow::new();
        row.set_title("Modo debug");
        row.set_subtitle("Captura de trazas del módem");
        row.add_suffix(&sw);
        row.set_activatable_widget(Some(&sw));
        g_debug.add(&row);
    }

    let status = ActionRow::new();
    status.set_title("Estado");
    status.set_subtitle("parado");
    status.set_subtitle_lines(0);
    status.set_subtitle_selectable(true);
    g_debug.add(&status);

    let cap = Button::with_label("Capturar 30 s");
    cap.set_valign(gtk::Align::Center);
    {
        let row = ActionRow::new();
        row.set_title("Captura puntual");
        row.set_subtitle("~/l2/*.muxz + .txt decodificado");
        row.add_suffix(&cap);
        g_debug.add(&row);
    }

    let clean_logs = Button::with_label("Limpiar");
    clean_logs.set_valign(gtk::Align::Center);
    clean_logs.add_css_class("destructive-action");
    let logs_row = ActionRow::new();
    logs_row.set_title("Logs del módem");
    logs_row.set_subtitle("…");
    logs_row.add_suffix(&clean_logs);
    g_debug.add(&logs_row);
    page_debug.add(&g_debug);
    {
        // tamaño de los logs: en un hilo (recorre 1-2 GB de directorios) y
        // cada 10 s
        let row = logs_row.clone();
        let (sz_tx, sz_rx) = channel::<String>();
        let tick = move || {
            let tx = sz_tx.clone();
            std::thread::spawn(move || {
                let n = mdlog::sessions().len();
                let _ = tx.send(format!("{} en {n} sesiones · se borran todas (el modo debug deja las 2 últimas)",
                                        mdlog::human(mdlog::log_bytes())));
            });
        };
        tick();
        glib::timeout_add_seconds_local(10, move || { tick(); glib::ControlFlow::Continue });
        glib::timeout_add_local(Duration::from_millis(500), move || {
            while let Ok(t) = sz_rx.try_recv() { row.set_subtitle(&t); }
            glib::ControlFlow::Continue
        });
    }

    // fuente GNSS compartida por el log y la fila «GNSS» (calentamiento)
    let gnss_hub = Gnss::new();
    let g_file = PreferencesGroup::new();
    g_file.set_title("Log a archivo");
    let sw_file = Switch::new();
    sw_file.set_valign(gtk::Align::Center);
    let fileinfo = ActionRow::new();
    fileinfo.set_title("Logear a archivo");
    fileinfo.set_subtitle("sin fichero");
    fileinfo.set_subtitle_lines(0);
    fileinfo.add_suffix(&sw_file);
    fileinfo.set_activatable_widget(Some(&sw_file));
    g_file.add(&fileinfo);
    // qué se escribe al encender «Logear a archivo» (se bloquea mientras escribe)
    let log_rows: Rc<Vec<gtk::Widget>> = {
        let mut v: Vec<gtk::Widget> = Vec::new();
        let opts = cfg.lock().map(|c| c.log).unwrap_or_default();
        let filas: [(&'static str, &str, &str, bool); 3] = [
            ("log_event", "Log de eventos",
             "lo que se ve en Vivo (.log), con una marca # pos al moverse", opts.event),
            ("log_gps", "Log GPS",
             "CSV con una pos por línea (.gps.csv): hora UTC, lat, lon, alt, precisión, velocidad, rumbo, origen",
             opts.gps),
            ("log_json", "Log JSON de señal",
             "una línea JSON por muestra (.signal.jsonl): hora, posición, celda servidora, vecinas y niveles",
             opts.json),
        ];
        for (key, title, sub, on) in filas {
            let row = ActionRow::new();
            row.set_title(title);
            row.set_subtitle(sub);
            row.set_subtitle_lines(0);
            let sw = Switch::new();
            sw.set_valign(gtk::Align::Center);
            sw.set_active(on);
            let cfg1 = cfg.clone();
            sw.connect_state_set(move |_, v| {
                if let Ok(mut c) = cfg1.lock() {
                    c.log.set(key, if v { "1" } else { "0" });
                    c.save();
                }
                glib::Propagation::Proceed
            });
            row.add_suffix(&sw);
            row.set_activatable_widget(Some(&sw));
            g_file.add(&row);
            v.push(row.upcast());
        }
        let spin = SpinRow::with_range(1.0, 600.0, 1.0);
        spin.set_title("Intervalo del JSON (s)");
        spin.set_value(opts.json_secs as f64);
        let cfg1 = cfg.clone();
        spin.connect_value_notify(move |r| {
            if let Ok(mut c) = cfg1.lock() {
                c.log.json_secs = (r.value() as u32).clamp(1, 600);
                c.save();
            }
        });
        g_file.add(&spin);
        v.push(spin.upcast());
        Rc::new(v)
    };
    // GNSS: encenderlo sin grabar (para calentarlo) y ver la calidad del fix
    {
        let row = ActionRow::new();
        row.set_title("GNSS");
        row.set_subtitle(&gnss_quality(&gnss_hub, gnss::now_unix()));
        row.set_subtitle_lines(0);
        let sw = Switch::new();
        sw.set_valign(gtk::Align::Center);
        row.add_suffix(&sw);
        row.set_activatable_widget(Some(&sw));
        g_file.add(&row);
        let hub = gnss_hub.clone();
        let row1 = row.clone();
        sw.connect_state_set(move |sw, on| {
            if on {
                if hub.acquire().is_err() {
                    let sw = sw.clone();
                    glib::idle_add_local_once(move || sw.set_active(false));
                }
            } else {
                hub.release();
            }
            row1.set_subtitle(&gnss_quality(&hub, gnss::now_unix()));
            glib::Propagation::Proceed
        });
        // gancho de diagnóstico: encender el GNSS al arrancar
        if std::env::var("FMD_GNSS").is_ok() {
            sw.set_active(true);
        }
        // la calidad se refresca cada segundo (sólo cambia el texto si hace falta)
        let hub = gnss_hub.clone();
        glib::timeout_add_seconds_local(1, move || {
            let t = gnss_quality(&hub, gnss::now_unix());
            if row.subtitle().map(|s| s != t).unwrap_or(true) {
                row.set_subtitle(&t);
            }
            glib::ControlFlow::Continue
        });
    }
    page_debug.add(&g_file);

    let g_reset = PreferencesGroup::new();
    g_reset.set_title("Mantenimiento");
    let reset = Button::with_label("Reset modem (CFUN 0/1)");
    reset.add_css_class("destructive-action");
    reset.add_css_class("pill");
    g_reset.add(&reset);
    page_debug.add(&g_reset);

    // ---------------- Vivo
    // OverlaySplitView: en pantalla estrecha la barra de filtros se abre
    // encima del contenido en vez de robar ancho.
    let page_live = OverlaySplitView::new();
    page_live.set_min_sidebar_width(230.0);
    page_live.set_max_sidebar_width(290.0);
    page_live.set_collapsed(true);
    page_live.set_show_sidebar(false);

    let content = GBox::new(gtk::Orientation::Vertical, 2);
    let bar = GBox::new(gtk::Orientation::Horizontal, 6);
    bar.set_margin_top(6);
    bar.set_margin_bottom(2);
    bar.set_margin_start(8);
    bar.set_margin_end(8);
    let side_btn = ToggleButton::new();
    side_btn.set_icon_name("view-list-symbolic");
    side_btn.set_tooltip_text(Some("Filtros"));
    let follow = ToggleButton::with_label("Seguir");
    let todomode = ToggleButton::with_label("Todo");
    todomode.set_active(cfg.lock().map(|c| c.level == 1).unwrap_or(true));
    todomode.set_tooltip_text(Some("Ver todo en vez de sólo lo útil (los grupos «Muy verboso» van aparte)"));
    let search = SearchEntry::new();
    search.set_placeholder_text(Some("buscar…"));
    search.set_hexpand(true);
    let clear = Button::from_icon_name("edit-clear-symbolic");
    clear.set_tooltip_text(Some("Limpiar"));
    bar.append(&side_btn);
    bar.append(&follow);
    bar.append(&todomode);
    bar.append(&search);
    bar.append(&clear);
    content.append(&bar);
    let liveinfo = Label::new(None);
    liveinfo.set_xalign(0.0);
    liveinfo.set_margin_start(10);
    liveinfo.add_css_class("caption");
    liveinfo.add_css_class("dim");
    content.append(&liveinfo);
    {
        let split = page_live.clone();
        side_btn.connect_toggled(move |b| split.set_show_sidebar(b.is_active()));
    }
    // gancho de diagnóstico: abrir la barra de filtros (capturas con FMD_SHOT)
    if std::env::var("FMD_SIDEBAR").is_ok() {
        side_btn.set_active(true);
    }

    let live = TextView::new();
    live.set_editable(false);
    live.set_cursor_visible(false);
    // en el teléfono la fila entera no cabe: envolver (el índice de línea
    // lógica, que es el que mapea al detalle, no cambia)
    live.set_wrap_mode(gtk::WrapMode::WordChar);
    let swin = ScrolledWindow::new();
    swin.set_vexpand(true);
    swin.set_hexpand(true);
    swin.set_propagate_natural_width(false);
    swin.set_propagate_natural_height(false);
    swin.set_child(Some(&live));
    content.append(&swin);
    page_live.set_content(Some(&content));

    // Reconstruye la vista desde el historial con los filtros actuales (al
    // tocar un chip, un módulo, un tipo o el buscador): como la versión Python.
    let replay: Rc<dyn Fn()> = {
        let live = live.clone();
        let entries = entries.clone();
        let hist = hist.clone();
        let cfg = cfg.clone();
        let last_mark = last_mark.clone();
        Rc::new(move || {
            let c = match cfg.lock() {
                Ok(c) => c.clone(),
                Err(_) => return,
            };
            let mut rows: Vec<Entry> = Vec::new();
            if let Ok(h) = hist.lock() {
                for e in h.iter() {
                    if !visible(&c, e) {
                        continue;
                    }
                    // mismo colapso de repeticiones que el tailer
                    if let Some(last) = rows.last_mut() {
                        if last.name == e.name && last.text == e.text {
                            last.count += 1;
                            continue;
                        }
                    }
                    let mut e2 = e.clone();
                    e2.count = 1;
                    rows.push(e2);
                }
            }
            if rows.len() > MAX_LINES as usize {
                let extra = rows.len() - MAX_LINES as usize;
                rows.drain(..extra);
            }
            let mut chunk = String::new();
            for e in &rows {
                chunk.push_str(&markup_line(&rendered(e), &e.stamp, e.count, 160));
                chunk.push('\n');
            }
            let buf = live.buffer();
            // el contador (xN) del tailer ya no corresponde a la última línea
            if let Some(m) = last_mark.borrow_mut().take() {
                buf.delete_mark(&m);
            }
            buf.set_text("");
            let mut end = buf.end_iter();
            buf.insert_markup(&mut end, &chunk);
            {
                let mut q = entries.borrow_mut();
                q.clear();
                q.extend(rows);
            }
            let mut end = buf.end_iter();
            live.scroll_to_iter(&mut end, 0.0, false, 0.0, 0.0);
        })
    };
    {
        let cfg1 = cfg.clone();
        let replay = replay.clone();
        search.connect_search_changed(move |e| {
            if let Ok(mut c) = cfg1.lock() {
                c.query = e.text().to_string().trim().to_lowercase();
            }
            replay();
        });
    }

    // ---- barra lateral: Mostrar / categorías / Tipos / Módulos
    let side = PreferencesPage::new();
    // interruptores de categoría en pantalla (barra lateral y pestaña Filtros)
    // y guarda para no re-disparar sus handlers al sincronizarlos
    let suppress: Rc<Cell<bool>> = Rc::new(Cell::new(false));
    let chips: Rc<RefCell<HashMap<&'static str, Switch>>> = Rc::new(RefCell::new(HashMap::new()));
    let tab_screen: Rc<RefCell<HashMap<&'static str, Switch>>> = Rc::new(RefCell::new(HashMap::new()));
    let tab_file: Rc<RefCell<HashMap<&'static str, Switch>>> = Rc::new(RefCell::new(HashMap::new()));

    let master = Switch::new();
    master.set_valign(gtk::Align::Center);
    master.set_active(cfg.lock().map(|c| c.all_screen()).unwrap_or(true));
    {
        let g = PreferencesGroup::new();
        g.set_title("Mostrar");
        let row = ActionRow::new();
        row.set_title("Todo");
        row.set_subtitle("todas las categorías");
        row.add_suffix(&master);
        row.set_activatable_widget(Some(&master));
        g.add(&row);
        side.add(&g);
    }
    // Muy verboso: un interruptor por grupo, encendido = se ve (como el
    // resto de filtros). Por defecto sólo las medidas de celda.
    {
        let g = PreferencesGroup::new();
        g.set_title("Muy verboso");
        g.set_description(Some("Trazas muy frecuentes; por defecto sólo las medidas de celda"));
        let filas: [(VerboseGroup, &str, &str); 4] = [
            (VerboseGroup::Meas, "Medidas de celda",
             "servidora y vecinas, L1; van por aquí, no por el tipo PHY"),
            (VerboseGroup::Config, "Consultas de configuración repetidas",
             "perfil SBP, mapeo de bandas, getters; apagado: sólo la primera vez y cada cambio de valor"),
            (VerboseGroup::Idle, "Mantenimiento en reposo",
             "reselección, paging, sueño del DSP, coexistencia Wi-Fi/BT"),
            (VerboseGroup::Logger, "Driver de log",
             "aserciones del secuenciador, puerto DHL, carga de filtros"),
        ];
        for (grp, title, sub) in filas {
            let row = ActionRow::new();
            row.set_title(title);
            row.set_subtitle(sub);
            row.set_subtitle_lines(0);
            let sw = Switch::new();
            sw.set_valign(gtk::Align::Center);
            sw.set_active(cfg.lock().map(|c| c.show.contains(&grp)).unwrap_or(grp.shown_by_default()));
            let cfg1 = cfg.clone();
            let replay = replay.clone();
            sw.connect_state_set(move |_, on| {
                if let Ok(mut c) = cfg1.lock() {
                    if on { c.show.insert(grp); } else { c.show.remove(&grp); }
                    c.save();
                }
                replay();
                glib::Propagation::Proceed
            });
            row.add_suffix(&sw);
            row.set_activatable_widget(Some(&sw));
            g.add(&row);
        }
        side.add(&g);
    }
    let sync_master: Rc<dyn Fn()> = {
        let master = master.clone();
        let cfg = cfg.clone();
        let suppress = suppress.clone();
        Rc::new(move || {
            let all = cfg.lock().map(|c| c.all_screen()).unwrap_or(true);
            if master.is_active() != all {
                suppress.set(true);
                master.set_active(all);
                suppress.set(false);
            }
        })
    };
    // Cambia una categoría en pantalla desde cualquiera de los dos sitios y
    // deja el otro igual.
    let apply_screen: Rc<dyn Fn(&str, bool)> = {
        let cfg = cfg.clone();
        let suppress = suppress.clone();
        let chips = chips.clone();
        let tab_screen = tab_screen.clone();
        let sync_master = sync_master.clone();
        let replay = replay.clone();
        Rc::new(move |key, on| {
            if let Ok(mut c) = cfg.lock() {
                if key == "_uncat" { c.uncat = on; } else { c.set_screen(key, on); }
                c.save();
            }
            suppress.set(true);
            for m in [&chips, &tab_screen] {
                if let Some(sw) = m.borrow().get(key) {
                    if sw.is_active() != on {
                        sw.set_active(on);
                    }
                }
            }
            suppress.set(false);
            sync_master();
            replay();
        })
    };
    {
        let cfg = cfg.clone();
        let suppress = suppress.clone();
        let chips = chips.clone();
        let tab_screen = tab_screen.clone();
        let replay = replay.clone();
        master.connect_state_set(move |_, on| {
            if suppress.get() {
                return glib::Propagation::Proceed;
            }
            if let Ok(mut c) = cfg.lock() {
                c.uncat = on;
                for r in c.rows.iter_mut() { r.2 = on; }
                c.save();
            }
            suppress.set(true);
            for m in [&chips, &tab_screen] {
                for sw in m.borrow().values() {
                    if sw.is_active() != on {
                        sw.set_active(on);
                    }
                }
            }
            suppress.set(false);
            replay();
            glib::Propagation::Proceed
        });
    }
    for (gtitle, keys) in FILTER_TREE {
        let g = PreferencesGroup::new();
        g.set_title(gtitle);
        for (key, lab) in keys.iter() {
            let key: &'static str = key;
            let row = ActionRow::new();
            row.set_title(lab);
            if key != "_uncat" {
                row.set_subtitle(key);
            }
            let sw = Switch::new();
            sw.set_valign(gtk::Align::Center);
            let on = cfg.lock()
                .map(|c| if key == "_uncat" { c.uncat } else { c.screen_on(key) })
                .unwrap_or(true);
            sw.set_active(on);
            {
                let apply = apply_screen.clone();
                let suppress = suppress.clone();
                sw.connect_state_set(move |_, v| {
                    if !suppress.get() {
                        apply(key, v);
                    }
                    glib::Propagation::Proceed
                });
            }
            row.add_suffix(&sw);
            row.set_activatable_widget(Some(&sw));
            g.add(&row);
            chips.borrow_mut().insert(key, sw);
        }
        side.add(&g);
    }
    {
        let g = PreferencesGroup::new();
        g.set_title("Tipos");
        g.set_description(Some("Familia de la traza según su id (errores y LPP se ven siempre)"));
        let fams: Vec<(&'static str, bool)> = cfg.lock().map(|c| c.fams.clone()).unwrap_or_default();
        for (fam, on) in fams {
            let row = ActionRow::new();
            row.set_title(fam);
            let sw = Switch::new();
            sw.set_valign(gtk::Align::Center);
            sw.set_active(on);
            let cfg1 = cfg.clone();
            let replay = replay.clone();
            sw.connect_state_set(move |_, v| {
                if let Ok(mut c) = cfg1.lock() {
                    if let Some(r) = c.fams.iter_mut().find(|r| r.0 == fam) {
                        r.1 = v;
                    }
                    c.save();
                }
                replay();
                glib::Propagation::Proceed
            });
            row.add_suffix(&sw);
            row.set_activatable_widget(Some(&sw));
            g.add(&row);
        }
        side.add(&g);
    }
    let mod_group = PreferencesGroup::new();
    mod_group.set_title("Módulos del log");
    mod_group.set_description(Some("Aparecen según se van viendo; apaga uno para ocultar sus trazas"));
    let mod_search = SearchEntry::new();
    mod_search.set_placeholder_text(Some("buscar módulo…"));
    mod_group.add(&mod_search);
    let mod_box = GBox::new(gtk::Orientation::Vertical, 2);
    mod_group.add(&mod_box);
    side.add(&mod_group);
    page_live.set_sidebar(Some(&side));

    // Se repinta sólo cuando cambia el número de módulos o la búsqueda, para
    // no perder el foco de un interruptor a mitad de pulsación.
    {
        let mod_box = mod_box.clone();
        let search = mod_search.clone();
        let stats_m = stats.clone();
        let cfg_m = cfg.clone();
        let replay = replay.clone();
        let last_sig: Rc<RefCell<(usize, String)>> = Rc::new(RefCell::new((usize::MAX, String::new())));
        glib::timeout_add_local(Duration::from_millis(1500), move || {
            let q = search.text().to_string().to_lowercase();
            let mut items: Vec<(String, u64)> = match stats_m.mods.lock() {
                Ok(m) => m.iter().map(|(k, v)| (k.clone(), *v)).collect(),
                Err(_) => return glib::ControlFlow::Continue,
            };
            let sig = (items.len(), q.clone());
            if *last_sig.borrow() == sig {
                return glib::ControlFlow::Continue;
            }
            *last_sig.borrow_mut() = sig;
            items.sort_by_key(|(_, v)| std::cmp::Reverse(*v));
            items.truncate(80);
            while let Some(ch) = mod_box.first_child() { mod_box.remove(&ch); }
            let offs: HashSet<String> = cfg_m.lock().map(|c| c.mods_off.clone()).unwrap_or_default();
            for (name, n) in items {
                let friendly = furimodem::decode::friendly_module(&name);
                let label = if friendly.is_empty() { name.clone() } else { friendly.to_string() };
                if !q.is_empty() && !label.to_lowercase().contains(&q) && !name.to_lowercase().contains(&q) {
                    continue;
                }
                let row = ActionRow::new();
                row.set_title(&label);
                row.set_subtitle(&format!("{name} · {n}"));
                let sw = Switch::new();
                sw.set_valign(gtk::Align::Center);
                sw.set_active(!offs.contains(&name));
                let name2 = name.clone();
                let cfg_o = cfg_m.clone();
                let replay = replay.clone();
                sw.connect_state_set(move |_, v| {
                    if let Ok(mut c) = cfg_o.lock() {
                        if v { c.mods_off.remove(&name2); } else { c.mods_off.insert(name2.clone()); }
                        c.save();
                    }
                    replay();
                    glib::Propagation::Proceed
                });
                row.add_suffix(&sw);
                row.set_activatable_widget(Some(&sw));
                mod_box.append(&row);
            }
            glib::ControlFlow::Continue
        });
    }

    // ---------------- Filtros
    // Archivo = entra en el volcado de la pestaña Log; Pantalla = Vivo (en
    // sincronía con los chips de la barra lateral). Debajo, presets.
    let page_filters = PreferencesPage::new();
    {
        let g = PreferencesGroup::new();
        g.set_title("Qué se vuelca y qué se muestra");
        g.set_description(Some("Archivo = entra en el volcado de Log · Pantalla = aparece en Vivo"));
        let rows: Vec<(&'static str, bool, bool)> = cfg.lock().map(|c| c.rows.clone()).unwrap_or_default();
        for (key, file, screen) in rows {
            let title = furimodem::CATEGORIES.iter().find(|c| c.key == key)
                .map(|c| c.title).unwrap_or(key);
            let row = ActionRow::new();
            row.set_title(title);
            row.set_subtitle(key);
            let sw_f = Switch::new();
            sw_f.set_valign(gtk::Align::Center);
            sw_f.set_active(file);
            {
                let cfg1 = cfg.clone();
                sw_f.connect_state_set(move |_, v| {
                    if let Ok(mut c) = cfg1.lock() {
                        c.set_file(key, v);
                        c.save();
                    }
                    glib::Propagation::Proceed
                });
            }
            let sw_s = Switch::new();
            sw_s.set_valign(gtk::Align::Center);
            sw_s.set_active(screen);
            {
                let apply = apply_screen.clone();
                let suppress = suppress.clone();
                sw_s.connect_state_set(move |_, v| {
                    if !suppress.get() {
                        apply(key, v);
                    }
                    glib::Propagation::Proceed
                });
            }
            let lf = Label::new(Some("Archivo"));
            lf.add_css_class("caption");
            let ls = Label::new(Some("Pantalla"));
            ls.add_css_class("caption");
            row.add_suffix(&lf);
            row.add_suffix(&sw_f);
            row.add_suffix(&ls);
            row.add_suffix(&sw_s);
            g.add(&row);
            tab_file.borrow_mut().insert(key, sw_f);
            tab_screen.borrow_mut().insert(key, sw_s);
        }
        page_filters.add(&g);
    }
    {
        let g = PreferencesGroup::new();
        g.set_title("Presets");
        g.set_description(Some("Dejan sólo esas categorías (archivo y pantalla) y ocultan lo sin clasificar"));
        let presets: [(&str, &[&str]); 2] = [
            ("Sólo lo importante", &["lpp", "auth", "handover"]),
            ("Todo menos ruido", &["lpp", "auth", "handover", "reg", "rrc", "nr"]),
        ];
        for (lab, keys) in presets {
            let row = ActionRow::new();
            row.set_title(lab);
            row.set_subtitle(&keys.join(", "));
            let b = Button::with_label("Aplicar");
            b.set_valign(gtk::Align::Center);
            let keys: Vec<&'static str> = keys.iter().map(|k| {
                furimodem::CATEGORIES.iter().find(|c| c.key == *k).map(|c| c.key).unwrap_or("")
            }).collect();
            let cfg = cfg.clone();
            let suppress = suppress.clone();
            let chips = chips.clone();
            let tab_screen = tab_screen.clone();
            let tab_file = tab_file.clone();
            let sync_master = sync_master.clone();
            let replay = replay.clone();
            b.connect_clicked(move |_| {
                let snapshot = match cfg.lock() {
                    Ok(mut c) => {
                        for r in c.rows.iter_mut() {
                            let on = keys.contains(&r.0);
                            r.1 = on;
                            r.2 = on;
                        }
                        c.uncat = false;
                        c.save();
                        c.rows.clone()
                    }
                    Err(_) => return,
                };
                suppress.set(true);
                for (k, f, sc) in &snapshot {
                    if let Some(sw) = tab_file.borrow().get(k) { sw.set_active(*f); }
                    for m in [&chips, &tab_screen] {
                        if let Some(sw) = m.borrow().get(k) { sw.set_active(*sc); }
                    }
                }
                if let Some(sw) = chips.borrow().get("_uncat") { sw.set_active(false); }
                suppress.set(false);
                sync_master();
                replay();
            });
            row.add_suffix(&b);
            g.add(&row);
        }
        page_filters.add(&g);
    }

    // ---------------- IDS
    // Arriba el servicio (systemd de usuario: el .deb lo instala sin
    // habilitar), debajo las alertas que va dejando en ids.jsonl.
    let page_ids = GBox::new(gtk::Orientation::Vertical, 6);
    let g_ids = PreferencesGroup::new();
    g_ids.set_title("Servicio IDS");
    g_ids.set_description(Some(IDS_SVC_DESC));
    g_ids.set_margin_top(12);
    g_ids.set_margin_start(12);
    g_ids.set_margin_end(12);
    let sw_ids = Switch::new();
    sw_ids.set_valign(gtk::Align::Center);
    let ids_row = ActionRow::new();
    ids_row.set_title("IDS activo");
    ids_row.set_subtitle("consultando…");
    ids_row.set_subtitle_lines(0);
    ids_row.add_suffix(&sw_ids);
    ids_row.set_activatable_widget(Some(&sw_ids));
    g_ids.add(&ids_row);
    // otro IDS con el cerrojo de instancia única (lppguard-ids, o fmd-ids
    // lanzado a mano): sólo se ve cuando el servicio no está en marcha
    let ids_other_row = ActionRow::new();
    ids_other_row.set_title("Hay otro IDS en marcha");
    ids_other_row.set_subtitle_lines(0);
    ids_other_row.set_visible(false);
    g_ids.add(&ids_other_row);
    let sw_ids_login = Switch::new();
    sw_ids_login.set_valign(gtk::Align::Center);
    let ids_login_row = ActionRow::new();
    ids_login_row.set_title("Arrancar al iniciar sesión");
    ids_login_row.set_subtitle("consultando…");
    ids_login_row.set_subtitle_lines(0);
    ids_login_row.add_suffix(&sw_ids_login);
    ids_login_row.set_activatable_widget(Some(&sw_ids_login));
    g_ids.add(&ids_login_row);
    page_ids.append(&g_ids);
    let ids_list = ListBox::new();
    ids_list.set_selection_mode(gtk::SelectionMode::None);
    let ids_win = ScrolledWindow::new();
    ids_win.set_vexpand(true);
    ids_win.set_child(Some(&ids_list));
    page_ids.append(&ids_win);

    // ---------------- Log
    // Subpestañas «Subir» (listado de logs, subida por SSH/S3, limpieza local
    // sólo tras subida correcta) y «Volcar» (el volcado con filtros de antes).
    let (page_log, entry, dumpbtn, logview) = build_log_tab();

    nb.add_titled(&page_debug, Some("debug"), "Debug");
    nb.add_titled(&page_live, Some("vivo"), "Vivo");
    nb.add_titled(&page_filters, Some("filtros"), "Filtros");

    // ---------------- Spoof
    // Falseo LPP (lppguard): estado real de la imagen del módem, interruptor
    // (apagado al abrir) con confirmación, reinicio pendiente y qué hace la
    // imagen por técnica.
    let page_spoof = Spoof::build(&nb);

    nb.add_titled(&page_spoof, Some("spoof"), "Spoof");
    nb.add_titled(&page_ids, Some("ids"), "IDS");
    nb.add_titled(&page_log, Some("log"), "Log");

    {
        let stats_p = stats.clone();
        let upd = move |nb: &ViewStack| {
            let vivo = nb.visible_child_name().map(|n| n == "vivo").unwrap_or(false);
            stats_p.paused.store(!vivo, Ordering::Relaxed);
        };
        upd(&nb);
        nb.connect_visible_child_name_notify(upd);
    }
    if let Ok(tab) = std::env::var("FMD_TAB") {
        let name = match tab.as_str() {
            "vivo" => "vivo", "filtros" => "filtros", "spoof" => "spoof",
            "ids" => "ids", "log" => "log", _ => "debug",
        };
        nb.set_visible_child_name(name);
    }

    // Pestanas abajo (ViewSwitcherBar), como el resto de apps de phosh.
    // set_reveal(true) es obligatorio: por defecto la barra viene oculta.
    let bottom = ViewSwitcherBar::builder().stack(&nb).build();
    bottom.set_reveal(true);
    // Estado del logger también en la cabecera: se ve desde cualquier pestaña.
    let hb = HeaderBar::new();
    let hstatus = Label::new(Some("parado"));
    hstatus.add_css_class("dim");
    hstatus.add_css_class("caption");
    hstatus.set_ellipsize(gtk::pango::EllipsizeMode::End);
    hstatus.set_max_width_chars(30);
    hb.pack_end(&hstatus);
    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&hb);
    toolbar.add_bottom_bar(&bottom);
    toolbar.set_content(Some(&nb));

    let win = ApplicationWindow::builder()
        .application(app)
        .title("FuriModem Debug")
        .default_width(430)
        .default_height(780)
        .content(&toolbar)
        .build();

    // ---- modo debug
    {
        let stx_dbg = stx.clone();
        let filter_c = filter.clone();
        let busy = busy.clone();
        let follow_sw = follow.clone();
        sw.connect_state_set(move |_, state| {
            if busy.swap(true, Ordering::SeqCst) {
                return glib::Propagation::Proceed;
            }
            if state && !follow_sw.is_active() {
                follow_sw.set_active(true);
            }
            let idx = filter_c.selected();
            let stx = stx_dbg.clone();
            let busy2 = busy.clone();
            std::thread::spawn(move || {
                let msg = if state {
                    format!("modo debug → {}", logger_start(idx))
                } else {
                    format!("modo debug → {}", logger_stop())
                };
                let _ = stx.send(msg);
                busy2.store(false, Ordering::SeqCst);
            });
            glib::Propagation::Proceed
        });
    }

    // ---- reset modem
    {
        let stx_r = stx.clone();
        let filter_c = filter.clone();
        let sw_c = sw.clone();
        let busy = busy.clone();
        reset.connect_clicked(move |_| {
            if busy.swap(true, Ordering::SeqCst) {
                let _ = stx_r.send("hay una operación en curso; espera".to_string());
                return;
            }
            let stx = stx_r.clone();
            let busy2 = busy.clone();
            let idx = filter_c.selected();
            let reanudar = sw_c.is_active();
            let _ = stx.send("reset: parando logger y reiniciando el módem…".to_string());
            let stx2 = stx.clone();
            std::thread::spawn(move || {
                let msg = reset_modem(idx, reanudar, &stx2);
                let _ = stx.send(msg);
                busy2.store(false, Ordering::SeqCst);
            });
        });
    }

    // ---- log a archivo: eventos, GPS y JSON de señal, con un solo interruptor
    let geolog: Rc<RefCell<Option<GeoLog>>> = Rc::new(RefCell::new(None));
    {
        let out = outlog.clone();
        let info = fileinfo.clone();
        let stx_f = stx.clone();
        let cfg_lvl = cfg.clone();
        let geolog = geolog.clone();
        let log_rows = log_rows.clone();
        let gnss_hub = gnss_hub.clone();
        sw_file.connect_state_set(move |sw, state| {
            if !state {
                *out.lock().unwrap() = None;
                // soltar el GeoLog para GeoClue y el hilo del JSON
                *geolog.borrow_mut() = None;
                for r in log_rows.iter() {
                    r.set_sensitive(true);
                }
                info.set_subtitle("log a archivo: parado");
                return glib::Propagation::Proceed;
            }
            let opts = cfg_lvl.lock().map(|c| c.log).unwrap_or_default();
            if !opts.any() {
                info.set_subtitle("nada que registrar: enciende al menos uno de los logs de abajo");
                let sw = sw.clone();
                glib::idle_add_local_once(move || sw.set_active(false));
                return glib::Propagation::Proceed;
            }
            let out_dir = out_dir();
            let _ = fs::create_dir_all(&out_dir);
            let stamp = Command::new("date").arg("+%Y%m%d-%H%M%S").output().ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_else(|| "log".to_string());
            let base = format!("{out_dir}/fmd-{stamp}");
            let mut avisos: Vec<String> = Vec::new();
            let mut exts: Vec<&str> = Vec::new();
            if opts.event {
                let path = PathBuf::from(format!("{base}.log"));
                match open_private(&path) {
                    Ok(mut f) => {
                        let cab = format!("# fmd-gui · log de la vista en vivo · {} · nivel={}{}\n",
                                          Command::new("date").arg("+%d/%m/%Y %H:%M:%S").output()
                                              .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                                              .unwrap_or_default(),
                                          if cfg_lvl.lock().map(|c| c.level).unwrap_or(0) == 1 { "todo" } else { "util" },
                                          " · posición: líneas «# pos lat,lon ±m origen hora_utc» (GeoClue)");
                        let _ = f.write_all(cab.as_bytes());
                        let cab_len = cab.len() as u64;
                        *out.lock().unwrap() = Some(OutLog { path: path.clone(), f, bytes: cab_len });
                        exts.push(".log");
                    }
                    Err(e) => avisos.push(format!("eventos: {e}")),
                }
            }
            let (g, mut av) = GeoLog::start(&base, opts, out.clone(), gnss_hub.clone());
            avisos.append(&mut av);
            for f in &g.files {
                let n = f.to_string_lossy();
                exts.push(if n.ends_with(".gps.csv") { ".gps.csv" } else { ".signal.jsonl" });
            }
            *geolog.borrow_mut() = Some(g);
            for r in log_rows.iter() {
                r.set_sensitive(false);
            }
            let ficheros = format!("{base} {}", exts.join(" "));
            let avisos = if avisos.is_empty() { String::new() } else { format!("\n⚠ {}", avisos.join("; ")) };
            let _ = stx_f.send(format!("log a archivo: {ficheros}"));
            info.set_subtitle(&format!("escribiendo en {ficheros}{avisos}"));
            // estado cada 2 s mientras escribe
            let (info2, geolog2, out2) = (info.clone(), geolog.clone(), out.clone());
            glib::timeout_add_seconds_local(2, move || {
                let g = geolog2.borrow();
                let Some(g) = g.as_ref() else { return glib::ControlFlow::Break };
                let st = out2.lock().map(|o| geolog_status(&o, g, opts)).unwrap_or_default();
                info2.set_subtitle(&format!("{ficheros}\n{st}{avisos}"));
                glib::ControlFlow::Continue
            });
            glib::Propagation::Proceed
        });
    }

    // ---- nivel del filtro (Útil / Todo)
    {
        let cfg1 = cfg.clone();
        let hist1 = hist.clone();
        let replay = replay.clone();
        todomode.connect_toggled(move |b| {
            if let Ok(mut c) = cfg1.lock() {
                c.level = if b.is_active() { 1 } else { 0 };
                c.save();
            }
            // el historial es de lo que pasa el nivel: se empieza de cero
            if let Ok(mut h) = hist1.lock() {
                h.clear();
            }
            replay();
        });
        if cfg.lock().map(|c| c.level).unwrap_or(0) == 1 {
            todomode.set_active(true);
        }
    }

    // ---- capturar / limpiar
    {
        let stx_cap = stx.clone();
        cap.connect_clicked(move |_| {
            let stx = stx_cap.clone();
            let _ = stx.send("capturando 30 s...".to_string());
            std::thread::spawn(move || {
                let home = std::env::var("HOME").unwrap_or_else(|_| "/home/furios".into());
                let out_dir = PathBuf::from(home).join("l2");
                let msg = match mdlog::capture(30, &out_dir, &lxc_sh, &ensure_device_env) {
                    Ok(c) => format!("captura: {} ({} trazas) + {}", c.txt.display(), c.records,
                                     c.muxz.file_name().and_then(|f| f.to_str()).unwrap_or("")),
                    Err(e) => format!("captura FALLO: {e}"),
                };
                let _ = stx.send(msg);
            });
        });
    }
    {
        let stx_l = stx.clone();
        clean_logs.connect_clicked(move |_| {
            let stx = stx_l.clone();
            let _ = stx.send("limpiando /data/mdlog...".to_string());
            std::thread::spawn(move || {
                let (n, bytes) = mdlog::prune(0, &lxc_sh);
                let _ = stx.send(format!("logs borrados: {n} sesiones, {} liberados", mdlog::human(bytes)));
            });
        });
    }
    // ---- tailer
    let tailer: Rc<RefCell<Option<Tailer>>> = Rc::new(RefCell::new(None));
    {
        let tailer = tailer.clone();
        let tx = tx.clone();
        let cfg = cfg.clone();
        let out = outlog.clone();
        let stats = stats.clone();
        let hist = hist.clone();
        let live_hint = live.clone();
        follow.connect_toggled(move |b| {
            let mut t = tailer.borrow_mut();
            if b.is_active() {
                // Si el log más reciente lleva >60 s sin crecer, el logger está
                // parado y la vista se quedaría en blanco sin explicación.
                let stale = newest_log()
                    .and_then(|p| fs::metadata(p).ok())
                    .and_then(|m| m.modified().ok())
                    .map(|t| t.elapsed().map(|d| d.as_secs() > 60).unwrap_or(true))
                    .unwrap_or(true);
                if stale {
                    let buf = live_hint.buffer();
                    let mut end = buf.end_iter();
                    buf.insert_markup(&mut end, "<span foreground=\"#e0af68\">-- el log del módem no crece: el logger está parado. \
Activa «Modo debug» en la pestaña Debug.</span>\n");
                }
                *t = Some(Tailer::start(tx.clone(), cfg.clone(), out.clone(), stats.clone(), hist.clone()));
            } else {
                *t = None;
            }
        });
    }
    if std::env::var("FMD_FOLLOW").map(|v| v != "0").unwrap_or(true) {
        follow.set_active(true);
    }
    // Pruebas: arranca/para el modo debug sin tocar la pantalla.
    if std::env::var("FMD_START").is_ok() {
        let sw = sw.clone();
        glib::timeout_add_seconds_local(1, move || {
            sw.set_active(true);
            glib::ControlFlow::Break
        });
    }
    if std::env::var("FMD_RESET").is_ok() {
        let reset = reset.clone();
        glib::timeout_add_seconds_local(1, move || {
            reset.emit_clicked();
            glib::ControlFlow::Break
        });
    }
    if let Ok(secs) = std::env::var("FMD_STOP_AFTER") {
        let secs: u32 = secs.parse().unwrap_or(20);
        let sw = sw.clone();
        glib::timeout_add_seconds_local(secs, move || {
            sw.set_active(false);
            glib::ControlFlow::Break
        });
    }

    // ---- pintar líneas (con colapso de repeticiones)
    {
        let live_click = live.clone();
        let live_tick = live.clone();
        let entries_c = entries.clone();
        // el click abre el detalle: se guarda lo necesario para la señal
        let entries_click = entries.clone();
        let parent = win.clone();
        let click = GestureClick::new();
        click.set_button(1);
        // released, no pressed: un arrastre para hacer scroll empieza con una
        // pulsación, y abría el detalle de la fila tocada
        click.connect_released(move |_, _, x, y| {
            let (bx, by) = live_click.window_to_buffer_coords(gtk::TextWindowType::Widget, x as i32, y as i32);
            if let Some((iter, _)) = live_click.iter_at_position(bx, by) {
                let idx = iter.line() as usize;
                let q = entries_click.borrow();
                if let Some(e) = q.get(idx) {
                    show_detail(&parent, e);
                }
            }
        });
        live.add_controller(click);

        let mark_tick = last_mark.clone();
        glib::timeout_add_local(Duration::from_millis(200), move || {
            let buf = live_tick.buffer();
            let mut last_bump: Option<u32> = None;
            let mut added: Vec<(Entry, String)> = Vec::new();
            // Se drena TODO lo pendiente: si llega más de lo que se puede
            // pintar, se tira lo más viejo y se avisa (la vista manda; el canal
            // no puede crecer sin límite a 2.000 líneas/s).
            const MAX_TICK: usize = 400;
            let mut omitidas = 0usize;
            while let Ok(msg) = rx.try_recv() {
                match msg {
                    Msg::Line(e, m) => {
                        added.push((*e, m));
                        if added.len() > MAX_TICK * 2 {
                            omitidas += MAX_TICK;
                            added.drain(..MAX_TICK);
                        }
                    }
                    Msg::Bump(c) => last_bump = Some(c),
                }
            }
            if added.len() > MAX_TICK {
                omitidas += added.len() - MAX_TICK;
                let extra = added.len() - MAX_TICK;
                added.drain(..extra);
            }
            if omitidas > 0 {
                last_bump = None; // el contador era de una línea que ya no está
                let e = Entry {
                    stamp: String::new(), name: String::new(), id: None, family: "SYS",
                    severity: Severity::Info, text: format!("{omitidas} líneas omitidas: la vista no da abasto"),
                    payload: Vec::new(), len: 0, offset: 0, count: 1, module: String::new(), cats: Vec::new(),
                    group: None, repeat: false,
                };
                let m = format!("<span foreground=\"#565f89\">-- {omitidas} líneas omitidas (la vista no da abasto; afina los filtros) --</span>");
                added.insert(0, (e, m));
            }
            if !added.is_empty() {
                let mut chunk = String::new();
                {
                    let mut q = entries_c.borrow_mut();
                    for (e, m) in &added {
                        q.push_back(e.clone());
                        chunk.push_str(m);
                        chunk.push('\n');
                    }
                }
                let mut end = buf.end_iter();
                buf.insert_markup(&mut end, &chunk);
                // marca al final de la última línea (antes del \n) para el contador
                let mut it = buf.end_iter();
                it.backward_char();
                let m = buf.create_mark(None, &it, true);
                {
                    let mut g = mark_tick.borrow_mut();
                    if let Some(old) = g.take() {
                        buf.delete_mark(&old);
                    }
                    *g = Some(m);
                }
                // recorte
                if buf.line_count() > MAX_LINES {
                    let cut_line = buf.line_count() - MAX_LINES + 500;
                    let mut start = buf.start_iter();
                    let mut cut = buf.iter_at_line(cut_line).unwrap_or_else(|| buf.end_iter());
                    buf.delete(&mut start, &mut cut);
                    let mut q = entries_c.borrow_mut();
                    for _ in 0..cut_line {
                        q.pop_front();
                    }
                }
                let mut end = buf.end_iter();
                live_tick.scroll_to_iter(&mut end, 0.0, false, 0.0, 0.0);
            }
            if let Some(c) = last_bump {
                let m = mark_tick.borrow().clone();
                if let Some(m) = m {
                    let mut s = buf.iter_at_mark(&m);
                    let mut e = s;
                    e.forward_to_line_end();
                    if s.offset() != e.offset() {
                        buf.delete(&mut s, &mut e);
                    }
                    let mut ins = buf.iter_at_mark(&m);
                    ins.forward_to_line_end();
                    buf.insert_markup(&mut ins, &format!(" <span foreground=\"#7dcfff\" weight=\"bold\">(x{c})</span>"));
                    if let Some(e) = entries_c.borrow_mut().back_mut() {
                        e.count = c;
                    }
                }
            }
            glib::ControlFlow::Continue
        });

        // limpiar
        let live2 = live.clone();
        let entries_l = entries.clone();
        let mark_l = last_mark.clone();
        let hist_l = hist.clone();
        clear.connect_clicked(move |_| {
            let buf = live2.buffer();
            buf.set_text("");
            entries_l.borrow_mut().clear();
            if let Ok(mut h) = hist_l.lock() {
                h.clear();
            }
            if let Some(m) = mark_l.borrow_mut().take() {
                buf.delete_mark(&m);
            }
        });
    }

    // ---- estadísticas del filtro
    {
        let info = liveinfo.clone();
        let stats = stats.clone();
        let (mut seen0, mut filt0) = (0usize, 0usize);
        glib::timeout_add_seconds_local(1, move || {
            let seen = stats.seen.load(Ordering::Relaxed);
            let filt = stats.filtered.load(Ordering::Relaxed);
            let ds = seen.saturating_sub(seen0);
            let df = filt.saturating_sub(filt0);
            seen0 = seen;
            filt0 = filt;
            if ds > 0 {
                let pct = if seen > 0 {
                    stats.shown.load(Ordering::Relaxed) as f64 * 100.0 / seen as f64
                } else {
                    0.0
                };
                let _ = df;
                let sk = stats.skipped.load(Ordering::Relaxed);
                info.set_text(&if sk > 0 {
                    format!("{ds}/s · {pct:.1}% · {sk} saltos")
                } else {
                    format!("{ds}/s · {pct:.1}%")
                });
                info.set_tooltip_text(Some(&format!(
                    "{} registros/s leídos del .muxz · {:.1}% llegan a la pantalla (el resto lo filtra la vista)",
                    ds, pct)));
            }
            glib::ControlFlow::Continue
        });
    }

    // ---- estado del logger
    {
        let status = status.clone();
        let hstatus = hstatus.clone();
        glib::timeout_add_local(Duration::from_millis(200), move || {
            while let Ok(msg) = srx.try_recv() {
                eprintln!("estado: {msg}");
                status.set_subtitle(&msg);
                hstatus.set_text(&msg);
            }
            glib::ControlFlow::Continue
        });
    }

    // ---- tamaño del fichero de log
    {
        let info = fileinfo.clone();
        let out = outlog.clone();
        glib::timeout_add_seconds_local(3, move || {
            let g = out.lock().unwrap();
            if let Some(o) = g.as_ref() {
                let sz = fs::metadata(&o.path).map(|m| m.len()).unwrap_or(o.bytes);
                let nombre = o.path.file_name().and_then(|s| s.to_str()).unwrap_or("log");
                let txt = if sz >= 1024 * 1024 {
                    format!("{nombre} · {:.1} MB", sz as f64 / 1048576.0)
                } else {
                    format!("{nombre} · {:.1} KB", sz as f64 / 1024.0)
                };
                info.set_subtitle(&txt);
            }
            glib::ControlFlow::Continue
        });
    }

    // ---- servicio del IDS (systemctl --user, nunca en el hilo de GTK)
    {
        let (jtx, jrx) = channel::<(usize, Option<&'static str>)>();
        let (itx, irx) = channel::<(usize, IdsSvc, Option<idslock::Holder>, Option<String>)>();
        // Un único hilo que atiende en orden: «arrancar» y «parar» seguidos no
        // se cruzan. Cada trabajo es (orden opcional + consulta del estado).
        std::thread::spawn(move || {
            while let Ok((g, verb)) = jrx.recv() {
                let err = verb.and_then(ids_svc_action);
                if itx.send((g, ids_svc_state(), idslock::holder(), err)).is_err() {
                    break;
                }
            }
        });
        // `generation` sube con cada orden del usuario: lo que llega de antes
        // trae el estado viejo y se descarta (si no, el interruptor rebota).
        // `pending` evita apilar consultas periódicas si systemctl va lento.
        let generation = Rc::new(Cell::new(0usize));
        let pending = Rc::new(Cell::new(0usize));
        let last_err: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
        let suppress = Rc::new(Cell::new(false));
        let job: Rc<dyn Fn(Option<&'static str>)> = {
            let generation = generation.clone();
            let pending = pending.clone();
            Rc::new(move |verb| {
                if verb.is_some() {
                    generation.set(generation.get() + 1);
                } else if pending.get() > 0 {
                    return; // ya viene un estado en camino
                }
                pending.set(pending.get() + 1);
                let _ = jtx.send((generation.get(), verb));
            })
        };
        let apply = {
            let (sw, sw_login) = (sw_ids.clone(), sw_ids_login.clone());
            let (row, row_login) = (ids_row.clone(), ids_login_row.clone());
            let other_row = ids_other_row.clone();
            let group = g_ids.clone();
            let suppress = suppress.clone();
            let last_err = last_err.clone();
            move |st: &IdsSvc, other: Option<&idslock::Holder>| {
                // reflejar el estado real sin volver a lanzar systemctl
                suppress.set(true);
                let mut desc = IDS_SVC_DESC.to_string();
                let ours = matches!(st, IdsSvc::Unit { active, .. }
                                    if matches!(active.as_str(), "active" | "activating" | "reloading"));
                let other = other.filter(|_| !ours);
                other_row.set_visible(other.is_some());
                if let Some(h) = other {
                    other_row.set_subtitle(&ids_other_text(h));
                }
                match st {
                    IdsSvc::Unit { active, enabled, global } => {
                        row.set_sensitive(true);
                        row_login.set_sensitive(true);
                        let on = matches!(active.as_str(), "active" | "activating" | "reloading");
                        if sw.is_active() != on {
                            sw.set_active(on);
                        }
                        row.set_subtitle(match active.as_str() {
                            "active" => "en marcha",
                            // Restart=always: si fmd-ids se cae, se queda aquí
                            "activating" => "arrancando… (si no pasa de aquí: journalctl --user -u furimodem-ids)",
                            "deactivating" => "parando…",
                            "failed" if other.is_some() => "no arranca mientras siga el otro IDS",
                            "failed" => "falló: journalctl --user -u furimodem-ids",
                            "inactive" => "parado",
                            otro => otro,
                        });
                        let en = enabled.starts_with("enabled");
                        if sw_login.is_active() != en {
                            sw_login.set_active(en);
                        }
                        let sub = if *global {
                            // aquí `systemctl --user disable` no llega
                            "habilitado para todos los usuarios en /etc/systemd/user (como hacía el \
                             paquete 0.1.0); para quitarlo: sudo systemctl --global disable \
                             furimodem-ids.service".to_string()
                        } else if en {
                            "sí: arranca solo al entrar en la sesión".to_string()
                        } else if enabled == "disabled" {
                            "no: sólo cuando lo actives aquí".to_string()
                        } else {
                            enabled.clone() // masked, static…
                        };
                        row_login.set_subtitle(&sub);
                    }
                    IdsSvc::Missing => {
                        for (s, r) in [(&sw, &row), (&sw_login, &row_login)] {
                            s.set_active(false);
                            r.set_sensitive(false);
                            r.set_subtitle("servicio no instalado");
                        }
                        desc = "furimodem-ids.service no está instalado (¿build de desarrollo?): instala el .deb, \
                                o copia pkg/furimodem-ids.service a ~/.config/systemd/user/ con ExecStart \
                                apuntando a tu fmd-ids".to_string();
                    }
                    IdsSvc::Fail(e) => {
                        for r in [&row, &row_login] {
                            r.set_sensitive(false);
                            r.set_subtitle("sin respuesta de systemd");
                        }
                        desc = format!("systemctl --user no responde: {e}");
                    }
                }
                if let Some(e) = last_err.borrow().as_ref() {
                    desc = format!("{desc}\nerror: {e}");
                }
                group.set_description(Some(&desc));
                suppress.set(false);
            }
        };
        {
            let generation = generation.clone();
            let last_err = last_err.clone();
            glib::timeout_add_local(Duration::from_millis(300), move || {
                while let Ok((g, st, other, err)) = irx.try_recv() {
                    pending.set(pending.get().saturating_sub(1));
                    // el error de una orden se guarda aunque ya haya otra
                    // detrás; su estado no, que es viejo
                    if err.is_some() {
                        *last_err.borrow_mut() = err;
                    }
                    if g == generation.get() {
                        apply(&st, other.as_ref());
                    }
                }
                glib::ControlFlow::Continue
            });
        }
        // los interruptores: como «Modo debug», la orden va a un hilo
        for (sw, row, verbs, busy_txt) in [
            (&sw_ids, &ids_row, ("start", "stop"), ("arrancando…", "parando…")),
            (&sw_ids_login, &ids_login_row, ("enable", "disable"), ("habilitando…", "deshabilitando…")),
        ] {
            let job = job.clone();
            let suppress = suppress.clone();
            let last_err = last_err.clone();
            let row = row.clone();
            sw.connect_state_set(move |_, on| {
                if !suppress.get() {
                    *last_err.borrow_mut() = None;
                    row.set_subtitle(if on { busy_txt.0 } else { busy_txt.1 });
                    job(Some(if on { verbs.0 } else { verbs.1 }));
                }
                glib::Propagation::Proceed
            });
        }
        // estado al abrir la pestaña y cada 5 s mientras se ve
        {
            let job = job.clone();
            nb.connect_visible_child_name_notify(move |nb| {
                if nb.visible_child_name().as_deref() == Some("ids") {
                    job(None);
                }
            });
        }
        {
            let job = job.clone();
            let nb = nb.clone();
            glib::timeout_add_seconds_local(5, move || {
                if nb.visible_child_name().as_deref() == Some("ids") {
                    job(None);
                }
                glib::ControlFlow::Continue
            });
        }
        job(None);
    }

    // ---- IDS con estilo del log en vivo
    {
        let list = ids_list.clone();
        let ids_win = ids_win.clone();
        let alerts_path = std::env::var("FMD_ALERTS").unwrap_or_else(|_| alerts_path());
        let mut seen = 0usize;
        glib::timeout_add_local(Duration::from_millis(1000), move || {
            if let Ok(txt) = fs::read_to_string(&alerts_path) {
                let lines: Vec<&str> = txt.lines().filter(|l| !l.trim().is_empty()).collect();
                if seen == 0 && lines.len() > 300 {
                    seen = lines.len() - 300;
                }
                if lines.len() > seen {
                    for l in &lines[seen..] {
                        if let Some(m) = ids_markup(l) {
                            let row = ListBoxRow::new();
                            row.set_activatable(false);
                            let lab = Label::new(None);
                            lab.set_markup(&m);
                            lab.set_xalign(0.0);
                            lab.set_wrap(true);
                            lab.set_margin_top(4);
                            lab.set_margin_bottom(4);
                            lab.set_margin_start(8);
                            lab.set_margin_end(8);
                            row.set_child(Some(&lab));
                            list.append(&row);
                        }
                    }
                    seen = lines.len();
                    let adj = ids_win.vadjustment();
                    adj.set_value((adj.upper() - adj.page_size()).max(adj.lower()));
                    while list.observe_children().n_items() > 400 {
                        if let Some(row) = list.row_at_index(0) {
                            list.remove(&row);
                        } else {
                            break;
                        }
                    }
                }
            }
            glib::ControlFlow::Continue
        });
    }

    // ---- volcado de un fichero
    {
        let entry = entry.clone();
        let _view = logview.clone();
        let cfg_d = cfg.clone();
        dumpbtn.connect_clicked(move |_| {
            let path = entry.text().to_string();
            if path.is_empty() {
                return;
            }
            let ltx = ltx.clone();
            let file_on: Vec<&'static str> = cfg_d.lock()
                .map(|c| c.rows.iter().filter(|r| r.1).map(|r| r.0).collect())
                .unwrap_or_default();
            std::thread::spawn(move || {
                const MAX: usize = 20000;
                let mut chunk = String::new();
                let mut lines = 0usize;
                let mut total = 0usize;
                if let Some(mut r) = MuxzReader::open(&path) {
                    'outer: while let Some(block) = r.next_block() {
                        for rec in records(&block) {
                            if rec.text.is_empty() && rec.id.is_none() {
                                continue;
                            }
                            let rr = render(&rec);
                            let hay = format!("{} {}", rr.name.as_deref().unwrap_or(""), rec.text);
                            let cats = classify(&hay);
                            let signalling = matches!(rr.family,
                                "EMM" | "ESM" | "NAS" | "RRC" | "NRRC" | "LPP" | "SIM" | "CS");
                            if !signalling && cats.is_empty() && rr.severity != Severity::Error {
                                continue;
                            }
                            // categoría con «Archivo» apagado en Filtros
                            if !cats.is_empty() && !cats.iter().any(|k| file_on.contains(k)) {
                                continue;
                            }
                            chunk.push_str(&markup(&rr));
                            chunk.push('\n');
                            lines += 1;
                            total += 1;
                            if lines >= 400 {
                                if ltx.send(std::mem::take(&mut chunk)).is_err() {
                                    return;
                                }
                                lines = 0;
                                if total >= MAX {
                                    let _ = ltx.send(format!(
                                        "<span foreground=\"#e0af68\">-- truncado en {MAX} líneas --</span>\n"));
                                    break 'outer;
                                }
                            }
                        }
                    }
                }
                if !chunk.is_empty() {
                    let _ = ltx.send(chunk);
                }
                let _ = ltx.send(format!(
                    "<span foreground=\"#565f89\">-- {total} líneas --</span>\n"));
            });
        });
    }
    {
        let logview = logview.clone();
        glib::timeout_add_local(Duration::from_millis(200), move || {
            while let Ok(txt) = lrx.try_recv() {
                let buf = logview.buffer();
                let mut end = buf.end_iter();
                buf.insert_markup(&mut end, &txt);
                logview.scroll_to_iter(&mut end, 0.0, false, 0.0, 0.0);
            }
            glib::ControlFlow::Continue
        });
    }

    if let Ok(path) = std::env::var("FMD_OPEN") {
        entry.set_text(&path);
        dumpbtn.emit_clicked();
    }

    // Presentar ANTES de preparar el contenedor: lxc_sh lanza subprocesos y
    // bloqueaba el bucle de GTK dejando la ventana sin aparecer.
    win.present();
    {
        let stx_env = stx.clone();
        std::thread::spawn(move || {
            let m = ensure_device_env();
            let _ = stx_env.send(format!("entorno: {m}"));
        });
    }

    // ---- ganchos de diagnóstico
    if std::env::var("FMD_LOGTOGGLE").is_ok() {
        sw_file.set_active(true);
    }
    if let Ok(pos) = std::env::var("FMD_CLICK") {
        let mut it = pos.split(',').filter_map(|v| v.trim().parse::<f64>().ok());
        let (x, y) = (it.next().unwrap_or(10.0), it.next().unwrap_or(10.0));
        let delay = std::env::var("FMD_SHOT_DELAY").ok()
            .and_then(|v| v.parse::<u32>().ok()).unwrap_or(8);
        let shot2 = std::env::var("FMD_SHOT_DETAIL").ok();
        let entries = entries.clone();
        let live_c = live.clone();
        let win2 = win.clone();
        glib::timeout_add_seconds_local(delay, move || {
            let (bx, by) = live_c.window_to_buffer_coords(gtk::TextWindowType::Widget,
                                                          x as i32, y as i32);
            if let Some((iter, _)) = live_c.iter_at_position(bx, by) {
                let idx = iter.line() as usize;
                println!("click ({x},{y}) -> buffer ({bx},{by}) línea {idx}");
                if let Some(e) = entries.borrow().get(idx).cloned() {
                    println!("click -> {}", e.name);
                    show_detail(&win2, &e);
                    if let Some(p) = shot2.clone() {
                        let w3 = win2.clone();
                        glib::timeout_add_seconds_local(1, move || {
                            shot_main(&w3, &p, 6);
                            glib::ControlFlow::Break
                        });
                    }
                }
            } else {
                println!("click ({x},{y}) -> sin iter");
            }
            glib::ControlFlow::Break
        });
    }
    if let Ok(idx) = std::env::var("FMD_DETAIL") {
        let idx: usize = idx.parse().unwrap_or(0);
        let delay = std::env::var("FMD_SHOT_DELAY").ok()
            .and_then(|v| v.parse::<u32>().ok()).unwrap_or(6);
        let shot2 = std::env::var("FMD_SHOT_DETAIL").ok();
        let entries = entries.clone();
        let win2 = win.clone();
        glib::timeout_add_seconds_local(delay, move || {
            if let Some(e) = entries.borrow().get(idx).cloned() {
                show_detail(&win2, &e);
                if let Some(p) = shot2.clone() {
                    let w3 = win2.clone();
                    glib::timeout_add_seconds_local(1, move || {
                        shot_main(&w3, &p, 6);
                        glib::ControlFlow::Break
                    });
                }
            }
            glib::ControlFlow::Break
        });
    }
    if let Ok(path) = std::env::var("FMD_SHOT") {
        let win2 = win.clone();
        let delay = std::env::var("FMD_SHOT_DELAY").ok()
            .and_then(|v| v.parse::<u32>().ok()).unwrap_or(3);
        glib::timeout_add_seconds_local(delay, move || {
            shot_main(&win2, &path, 8);
            glib::ControlFlow::Break
        });
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn gnss_textos() {
        assert_eq!(human_age(45.0), "45 s");
        assert_eq!(human_age(180.0), "3 min");
        assert_eq!(human_age(7200.0), "2 h");
        assert_eq!(human_age(194_944.0), "2 d");
        let g = Gnss::new();
        assert!(!g.active());
        assert!(gnss_quality(&g, 0.0).starts_with("apagado"));
        *g.error.borrow_mut() = Some("sin permiso".into());
        assert_eq!(gnss_quality(&g, 0.0), "apagado · sin permiso");
        // dar de baja sin estar dado de alta no deja el contador por debajo de 0
        g.release();
        assert_eq!(g.users.get(), 0);
    }

    #[test]
    fn log_opts_guardar_y_leer() {
        let d = LogOpts::default();
        assert!(d.event && d.gps && d.json && d.json_secs == 5 && d.any());
        let mut o = LogOpts::default();
        for l in "log_event 0\nlog_gps 1\nlog_json 0\nlog_json_secs 9999\n".lines() {
            let p: Vec<&str> = l.split_whitespace().collect();
            o.set(p[0], p[1]);
        }
        assert_eq!(o, LogOpts { event: false, gps: true, json: false, json_secs: 600 });
        let mut r = LogOpts::default();
        for l in o.save().lines() {
            let p: Vec<&str> = l.split_whitespace().collect();
            r.set(p[0], p[1]);
        }
        assert_eq!(r, o);
        assert!(!LogOpts { event: false, gps: false, json: false, json_secs: 5 }.any());
    }

    #[test]
    fn marcas_de_posicion() {
        let f = |unix: f64, lat: f64, acc: f64| Fix::from_raw(unix, lat, -3.7, 0.0, acc, -1.0, -1.0, "Hybris location");
        let a = f(0.0, 40.0, 5.0);
        // 0,0001° de latitud ≈ 11 m
        assert!((dist_m(&a, &f(0.0, 40.0001, 5.0)) - 11.1).abs() < 0.5);
        assert!(mark_due(None, &a));
        assert!(!mark_due(Some(&a), &f(10.0, 40.0001, 5.0)), "11 m < 25 m");
        assert!(mark_due(Some(&a), &f(10.0, 40.0003, 5.0)), "33 m");
        assert!(!mark_due(Some(&a), &f(10.0, 40.0003, 50.0)), "33 m < precisión 50 m");
        assert!(mark_due(Some(&a), &f(60.0, 40.0, 5.0)), "60 s sin marca");
    }

    use super::*;

    /// Salida de `lppguard-tech.sh all` con la imagen parcheada recomendada
    /// (formato del script de furimodem-fw-fun más las claves de L2). Trae
    /// veredictos que la pestaña no enseña (em, cellid, epdu, tst).
    const ACTIVO: &str = "\
fuente: /dev/disk/by-partlabel/md1img_a slot-activo=a
imagen: parche+lppe-off sha256=c278528b0aec313e9d34d7b1ff425034868dce7f12acb7cddeb004fad0f6199f
parches: P0 P1 P2 P4 P6 | originales: P3 P5 P7 P8 P9
serie: no
falseo: activo
pendiente-reinicio: no
agnss: FALSEA lat=0 lon=0 alt=0
ecid: RECHAZA locationError requestedMethodNotSupported
veredicto gnss: ACTIVA - A-GNSS contesta siempre locationEstimate fijo (lat=0 lon=0 alt=0)
veredicto ecid: RECHAZA - locationError requestedMethodNotSupported
veredicto em: SIN-EFECTO - ninguna via AT/EM cambia la respuesta LPP de plano de control (EM solo observa)
veredicto cellid: RECHAZA - ECID y OTDOA no se contestan; la red sigue sabiendo la celda servidora (Cell-ID) y su TA
veredicto epdu: RECHAZA - LPPe desactivado en LPP (no se reenvia nada al AP; AP cp_lppe_enable=true)
veredicto tst: RIESGO - falta P9 (--tst-guard)
";

    /// La de serie, con un cambio pendiente que escribió otra app.
    const SERIE_LPPGUARD: &str = "\
imagen: original sha256=ab524eb28a362d586c25584a814040b8bce4f2ebde5cfbd6286072bc065c05a2
serie: si
falseo: desactivado
pendiente-reinicio: si
pendiente-de: lppguard
veredicto gnss: INACTIVA - A-GNSS contesta con la posicion real del motor GNSS
veredicto ecid: REAL - medidas ERRC (RSRP/RSRQ/Rx-Tx de la servidora + vecinas)
";

    #[test]
    fn parsea_activo() {
        let st = parse_lppguard(ACTIVO);
        assert_eq!(st.falseo, Falseo::Activo);
        assert_eq!(st.serie, Some(false));
        assert!(!st.pendiente);
        assert_eq!(st.pendiente_de, None);
        assert!(st.imagen.starts_with("parche+lppe-off sha256=c278"));
        assert_eq!(st.sha(), "c278528b0aec313e9d34d7b1ff425034868dce7f12acb7cddeb004fad0f6199f");
        assert_eq!(st.veredictos.len(), 6);
        let g = st.veredicto("gnss").unwrap();
        assert_eq!(g.estado, "ACTIVA");
        assert_eq!(g.texto, "A-GNSS contesta siempre locationEstimate fijo (lat=0 lon=0 alt=0)");
        let e = st.veredicto("ecid").unwrap();
        assert_eq!((e.estado.as_str(), e.texto.as_str()), ("RECHAZA", "locationError requestedMethodNotSupported"));
        // el texto puede llevar «:» y paréntesis
        assert!(st.veredicto("epdu").unwrap().texto.ends_with("cp_lppe_enable=true)"));
        assert!(st.veredicto("nr").is_none());
        assert_eq!(imagen_corta(&st.imagen), "parche+lppe-off · c278528b0aec…");
        assert_eq!(lpp_image_state(&st).0, "falseo activo");
        assert_eq!(lpp_image_detail(&st),
                   "parche+lppe-off · c278528b0aec… (no es la de serie)\nes la imagen que arrancará el módem");
    }

    #[test]
    fn parsea_serie_pendiente_de_otra_app() {
        let st = parse_lppguard(SERIE_LPPGUARD);
        assert_eq!(st.falseo, Falseo::Desactivado);
        assert_eq!(st.serie, Some(true));
        assert!(st.pendiente);
        assert_eq!(st.pendiente_de.as_deref(), Some("lppguard"));
        assert_eq!(lpp_image_state(&st).0, "de serie");
        assert_eq!(lpp_writer(&st), "lppguard");
        assert!(lpp_image_detail(&st).ends_with("el módem la cargará al reiniciar; hasta entonces sigue con la anterior"));
        let mia = LppStatus { pendiente_de: Some(LPP_APP.into()), ..st.clone() };
        assert_eq!(lpp_writer(&mia), "esta app (furimodem-debug)");
        // pendiente sin app (o «desconocido»): no se inventa ninguna
        let sin = LppStatus { pendiente_de: None, ..st.clone() };
        assert_eq!(lpp_writer(&sin), "una app desconocida");
        let desc = parse_lppguard("pendiente-reinicio: si\npendiente-de: desconocido\n");
        assert_eq!(lpp_writer(&desc), "una app desconocida");
        // desactivado pero sin ser la de serie
        let otra = LppStatus { serie: Some(false), ..st };
        assert_eq!(lpp_image_state(&otra).0, "sin falseo (no es la de serie)");
    }

    #[test]
    fn parsea_desconocido_y_basura() {
        let st = parse_lppguard("hola\n\n: nada\nfalseo: quizá\nserie: desconocido\npendiente-de:\n\
            veredicto gnss:PARCIAL\nveredicto ecid: RECHAZA locationError requestedMethodNotSupported\n\
            aviso: el telefono arranca del slot b; md1img_a NO es la imagen en uso\n");
        assert_eq!(st.falseo, Falseo::Desconocido);
        assert_eq!(st.serie, None);
        assert!(!st.pendiente);
        assert_eq!(st.pendiente_de, None);
        assert_eq!(st.veredicto("gnss").unwrap().estado, "PARCIAL");
        assert_eq!(st.veredicto("gnss").unwrap().texto, "");
        // salida de una técnica suelta: sin « - »
        let e = st.veredicto("ecid").unwrap();
        assert_eq!((e.estado.as_str(), e.texto.as_str()), ("RECHAZA", "locationError requestedMethodNotSupported"));
        assert_eq!(st.avisos.len(), 1);
        assert_eq!(lpp_image_state(&st).0, "desconocida");
        assert_eq!(st.sha(), "");
        assert_eq!(parse_lppguard(""), LppStatus::default());
    }

    /// Lo que se compara justo antes de escribir.
    #[test]
    fn cambios_antes_de_escribir() {
        let a = parse_lppguard(ACTIVO);
        assert!(lpp_cambios(&a, &a.clone()).is_empty());
        // otro texto de los veredictos o avisos nuevos no cuentan
        let mut b = a.clone();
        b.avisos.push("algo".into());
        b.veredictos.clear();
        assert!(lpp_cambios(&a, &b).is_empty());
        // otra imagen (otra app la ha escrito)
        let s = parse_lppguard(SERIE_LPPGUARD);
        let c = lpp_cambios(&a, &s);
        assert_eq!(c.len(), 3, "{c:?}");
        assert!(c[0].starts_with("imagen parche+lppe-off · c278528b0aec… → original · ab524eb28a36…"));
        assert_eq!(c[1], "estado: falseo activo → de serie");
        assert_eq!(c[2], "reinicio pendiente: nada → pendiente de lppguard");
        // misma imagen, pero ahora hay un reinicio pendiente, o lo escribió otra
        let p = LppStatus { pendiente: true, pendiente_de: Some("lppguard".into()), ..a.clone() };
        assert_eq!(lpp_cambios(&a, &p), ["reinicio pendiente: nada → pendiente de lppguard"]);
        let q = LppStatus { pendiente_de: Some(LPP_APP.into()), ..p.clone() };
        assert_eq!(lpp_cambios(&p, &q).len(), 1);
        // mismo sha, otro falseo (p. ej. slot b)
        let d = LppStatus { falseo: Falseo::Desconocido, ..a.clone() };
        assert_eq!(lpp_cambios(&a, &d), ["estado: falseo activo → desconocida"]);
    }

    #[test]
    fn resultado_del_estado() {
        let err = "error: no se puede leer /dev/disk/by-partlabel/md1img_a o no contiene una imagen md1rom\n\
                   veredicto all: DESCONOCIDO - sin lectura de la particion (¿root?)\n";
        assert_eq!(lppguard_result(Some(2), err, ""),
                   Err("no se puede leer /dev/disk/by-partlabel/md1img_a o no contiene una imagen md1rom".into()));
        assert_eq!(lppguard_result(Some(127), "", "Error executing command as another user: Not authorized\n"),
                   Err("Error executing command as another user: Not authorized".into()));
        assert_eq!(lppguard_result(Some(126), "", ""), Err("autorización cancelada".into()));
        assert_eq!(lppguard_result(Some(1), "", ""), Err("salió con código 1".into()));
        assert_eq!(lppguard_result(Some(0), ACTIVO, "").map(|s| s.falseo), Ok(Falseo::Activo));
    }

    #[test]
    fn lineas_de_modem_image() {
        assert_eq!(parse_img_line("paso: slot activo: a"), ImgLine::Paso("slot activo: a".into()));
        assert_eq!(parse_img_line("ok: imagen de serie escrita; reinicia para aplicar\n"),
                   ImgLine::Ok("imagen de serie escrita; reinicia para aplicar".into()));
        assert_eq!(parse_img_line("error: dd ha fallado"), ImgLine::Error("dd ha fallado".into()));
        assert_eq!(parse_img_line("error: otra app está escribiendo md1img; espera a que acabe"),
                   ImgLine::Error("otra app está escribiendo md1img; espera a que acabe".into()));
        assert_eq!(parse_img_line("otra cosa"), ImgLine::Otra("otra cosa".into()));
    }

    #[test]
    fn resultado_de_modem_image() {
        assert_eq!(img_result(Some(0), Some(Ok("hecho".into())), ""), ImgFin::Ok("hecho".into()));
        assert_eq!(img_result(Some(1), Some(Err("no".into())), "x"), ImgFin::Error("no".into()));
        assert!(matches!(img_result(Some(1), Some(Ok("hecho".into())), ""), ImgFin::Error(_)));
        // pkexec: 126 = diálogo cancelado, 127 = sin autorización; nada escrito
        assert_eq!(img_result(Some(126), None, ""), ImgFin::Cancelado);
        assert_eq!(img_result(Some(127), None, "Error executing command as another user: Not authorized"),
                   ImgFin::Cancelado);
        // la última línea del ayudante manda aunque pkexec devuelva otra cosa
        assert_eq!(img_result(Some(127), Some(Err("dd ha fallado".into())), ""),
                   ImgFin::Error("dd ha fallado".into()));
        assert_eq!(img_result(Some(1), None, "algo raro\n"), ImgFin::Error("algo raro".into()));
        assert!(matches!(img_result(None, None, ""), ImgFin::Error(_)));
        assert!(matches!(img_result(Some(0), None, ""), ImgFin::Ok(_)));
    }

    #[test]
    fn etiquetas_y_colores() {
        let st = parse_lppguard(ACTIVO);
        let g = st.veredicto("gnss").unwrap();
        let e = st.veredicto("ecid").unwrap();
        assert_eq!(tech_sub("gnss", g), "posición fija 0,0 desde el firmware del módem");
        assert_eq!(tech_sub("ecid", e), "rechazado: el módem contesta «método no soportado»");
        // sólo se enseñan las técnicas comprobadas
        assert_eq!(LPP_TECHS.iter().map(|t| t.0).collect::<Vec<_>>(), ["gnss", "ecid"]);
        let v = |estado: &str, texto: &str| Veredicto { tech: String::new(), estado: estado.into(), texto: texto.into() };
        // otra imagen: otras coordenadas, o E-CID que calla en vez de rechazar
        assert_eq!(tech_label("gnss", &v("ACTIVA", "A-GNSS contesta siempre locationEstimate fijo \
                                                    (coordenadas fijas (no identificadas))")), None);
        let cuatro = v("RECHAZA", "sin P4 (imagen de 4 saltos: el README documenta silencio)");
        assert_eq!(tech_label("ecid", &cuatro), None);
        assert_eq!(tech_sub("ecid", &cuatro), cuatro.texto);
        assert_eq!(tech_sub("ecid", &v("MINIMIZA", "solo celda servidora")), "solo celda servidora");
        assert_eq!(tech_sub("gnss", &v("DESCONOCIDO", "")), "desconocido");
        assert!(tech_label("ecid", &v("REAL", "medidas ERRC")).unwrap().contains("reales"));
        assert_eq!(estado_color("ACTIVA"), "#9ece6a");
        assert_eq!(estado_color("RECHAZA"), "#9ece6a");
        assert_eq!(estado_color("REAL"), tier_color(0));
        assert_eq!(estado_color("MINIMIZA"), tier_color(1));
        assert_eq!(estado_color("PARCIAL"), tier_color(1));
        assert_eq!(estado_corto("NO-IMPLEMENTADO"), "no implementado");
        assert!(Escritura::Apply(PathBuf::from("/x.img")).activa());
        assert!(!Escritura::Stock.activa());
    }

    #[test]
    fn otro_ids() {
        let h = |n: &str, p: Option<u32>| idslock::Holder { name: n.into(), pid: p };
        assert!(ids_other_text(&h("lppguard-ids", Some(4242))).starts_with("lppguard-ids (pid 4242). "));
        assert!(ids_other_text(&h("fmd-ids", Some(7))).starts_with("fmd-ids fuera del servicio (pid 7)"));
        assert!(ids_other_text(&h("?", Some(9))).starts_with("un IDS sin nombre (pid 9)"));
        assert!(ids_other_text(&h("?", None)).starts_with("un IDS sin nombre."));
    }
}
