//! fmd-ids - IDS del módem: detecta peticiones de localización (LPP) y más.
//!
//! Dos fuentes: el stream de logd por socket (push) y las trazas DHL del
//! módem ya decodificadas (`spawn_dhl_monitor`), más un monitor AT de PLMN.
//!
//! Una sola instancia por usuario, compartida con los IDS de otras apps
//! (`furimodem::idslock`): si ya hay uno, `ya hay un IDS en marcha: <nombre>
//! <pid>` y sale con 75.

use std::fs::OpenOptions;
use std::os::unix::io::RawFd;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use furimodem::idslock;

static TEST_MODE: AtomicBool = AtomicBool::new(false);

const LOGDR: &str = "/dev/socket/logdr";
/// `$XDG_DATA_HOME/furimodem-debug` (la GUI lee `ids.jsonl` del mismo sitio).
fn data_dir() -> String {
    let base = std::env::var("XDG_DATA_HOME").unwrap_or_else(|_| {
        format!("{}/.local/share", std::env::var("HOME").unwrap_or_else(|_| "/home/furios".into()))
    });
    format!("{base}/furimodem-debug")
}
const AF_UNIX: i32 = 1;
const SOCK_SEQPACKET: i32 = 5;

extern "C" {
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn connect(fd: i32, addr: *const u8, len: u32) -> i32;
    fn send(fd: i32, buf: *const u8, len: usize, flags: i32) -> isize;
    fn recv(fd: i32, buf: *mut u8, len: usize, flags: i32) -> isize;
    fn close(fd: i32) -> i32;
}

struct Rule {
    key: &'static str,
    title: &'static str,
    needle: &'static str,
    also: Option<&'static str>,
    exclude: Option<&'static str>,
    severity: &'static str,
    notify: bool,
    /// Segundos en los que otra coincidencia con la misma `key` no vuelve a
    /// alertar (el dedupe es por clave, compartido entre reglas y fuentes).
    window: u64,
}

/// Las mismas reglas se pasan por logd (AP) y por el log DHL del módem ya
/// decodificado: las agujas de cada fuente no aparecen en la otra.
///
/// Sólo hechos que un usuario querría saber. Lo que es funcionamiento normal
/// de la radio (cambios de celda o de PLMN, RLF, handovers fallidos,
/// mensajes LPP rutinarios como el intercambio de capacidades) no alerta.
const RULES: &[Rule] = &[
    // LP: la red pide la ubicación. El mismo hecho se ve por dos sitios: la
    // traza de la petición en el plano de control (DHL; el AP no la ve) y el
    // módem abriendo GNSS en el AP (logd), si necesita medir. Misma clave y
    // ventana: una alerta por petición venga por donde venga (lppguard cuenta
    // cada línea `lpp.*` como una petición).
    Rule { key: "lpp.request", title: "La red pide la ubicación (LPP)",
           needle: "LPP_LOC_PRECHECK_COMMON_REQUEST_LOCATION_INFORMATION", also: None,
           exclude: None, severity: "critical", notify: true, window: 10 },
    Rule { key: "lpp.request", title: "La red pide la ubicación (LPP)",
           needle: "agps_open_gps_req", also: Some("Mediatek Modem"),
           exclude: Some("emergency_call=1"), severity: "critical", notify: true, window: 10 },
    // ID-04: el UE rechaza la autenticación de la red (MAC o sync failure):
    // quien la pide no conoce la clave de la SIM, firma típica de una
    // estación base falsa. Agujas de logd (RIL) y de DHL (NAS).
    Rule { key: "sec.auth_fail", title: "Autenticación de la red rechazada",
           needle: "AUTHENTICATION_FAILURE", also: None, exclude: None,
           severity: "warning", notify: true, window: 600 },
    Rule { key: "sec.auth_fail", title: "Autenticación de la red rechazada",
           needle: "authentication_failure", also: None, exclude: None,
           severity: "warning", notify: true, window: 600 },
    Rule { key: "sec.auth_fail", title: "Autenticación de la red rechazada",
           needle: "MAC failure", also: None, exclude: None,
           severity: "warning", notify: true, window: 600 },
];

/// LP-01: a partir de cuántas peticiones LPP en una hora se avisa aparte.
const LPP_FREQ_MIN: usize = 3;

/// Tags de logd que son ruido del sistema (gráficos, audio, cámara) y no
/// tienen nada que ver con el módem. logd mezcla buffers: se filtra por tag.
const NOISE_TAGS: &[&str] = &[
    "hwcomposer", "AAL", "ULogGuard", "StNfcHal", "SurfaceFlinger", "Gralloc",
    "allocator", "audio_hw_primary", "AudioFlinger", "chatty", "libc",
    "OpenGLRenderer", "BLASTBufferQueue", "Layer", "RenderEngine",
    "AudioALSAPlaybackHandlerBase", "focaltech:ft93xx:core",
];

static EVENTS: AtomicUsize = AtomicUsize::new(0);
/// Registros DHL examinados (para `--once`).
static DHL_SEEN: AtomicUsize = AtomicUsize::new(0);

/// Lo que RF-02 necesita de la SIM. Del IMSI sólo se guardan los 6 primeros
/// dígitos (MCC + MNC de 2 o 3 cifras): el IMSI completo identifica al
/// abonado y no debe acabar en alertas ni en logs.
#[derive(Debug, Default, PartialEq)]
struct Sim {
    /// PLMN de casa: MCC+MNC.
    home: Option<String>,
    /// Prefijo del IMSI (`SubscriberIdentity`), 6 dígitos como mucho.
    imsi_pref: Option<String>,
}

/// Parsea la salida de `busctl call … org.ofono.SimManager GetProperties`
/// (`a{sv} N … "MobileCountryCode" s "214" "MobileNetworkCode" s "07" …`).
/// Sin SIM, o con oFono aún sin leerla, faltan las claves: `Sim` vacío.
fn parse_sim(s: &str) -> Sim {
    let grab = |key: &str| -> Option<String> {
        // `"MobileCountryCode" s "214"`: comilla + clave + `" s "` = len+6
        let i = s.find(&format!("\"{key}\" s \""))?;
        let rest = &s[i + key.len() + 6..];
        let v = &rest[..rest.find('"')?];
        (!v.is_empty() && v.bytes().all(|b| b.is_ascii_digit())).then(|| v.to_string())
    };
    let home = match (grab("MobileCountryCode"), grab("MobileNetworkCode")) {
        (Some(mcc), Some(mnc)) if mcc.len() == 3 && (2..=3).contains(&mnc.len()) => Some(mcc + &mnc),
        _ => None,
    };
    let imsi_pref = grab("SubscriberIdentity").filter(|i| i.len() >= 6).map(|i| i[..6].to_string());
    Sim { home, imsi_pref }
}

/// La SIM según oFono (vacía si oFono o la SIM no están listos).
fn sim_info() -> Sim {
    Command::new("busctl")
        .args(["call", "org.ofono", "/ril_0", "org.ofono.SimManager", "GetProperties"])
        .output()
        .map(|o| parse_sim(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default()
}

/// Estado de registro según oFono: "registered" (red de casa o equivalente,
/// p. ej. un OMV sobre otra red) o "roaming".
fn net_status() -> String {
    let out = Command::new("busctl")
        .args(["call", "org.ofono", "/ril_0", "org.ofono.NetworkRegistration", "GetProperties"])
        .output();
    let s = out.map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
    s.find("\"Status\" s \"")
        .map(|i| s[i + 12..].split('"').next().unwrap_or("").to_string())
        .unwrap_or_default()
}

/// PLMN extra que el usuario da por buenas (p. ej. una red de pruebas o un
/// operador con el que tiene acuerdo y oFono marca como roaming), con
/// FMD_PLMNS="00101,21407". Por defecto ninguna: el IDS no sabe nada de
/// ninguna red concreta, sólo de la SIM.
fn extra_plmns() -> Vec<String> {
    std::env::var("FMD_PLMNS")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// PLMN que no disparan RF-02: las extra de `FMD_PLMNS`, la de casa de la SIM y la
/// que sale del IMSI. `imsi` puede ser el IMSI o su prefijo (bastan 6
/// dígitos); de él sólo se devuelve MCC+MNC.
fn expected_plmns(home: Option<&str>, imsi: Option<&str>, lab: &[String]) -> Vec<String> {
    // MNC de 2 o 3 cifras: con el home PLMN se sabe cuál; si no, valen los
    // prefijos de 5 y de 6 dígitos.
    let del_imsi = [5, 6]
        .into_iter()
        .filter(|&n| home.is_none_or(|h| h.len() == n))
        .filter_map(|n| imsi?.get(..n));
    let mut v = lab.to_vec();
    for p in home.into_iter().chain(del_imsi) {
        if !v.iter().any(|x| x == p) {
            v.push(p.to_string());
        }
    }
    v
}

/// RF-02: PLMN observada que no es extra (`FMD_PLMNS`), ni la de casa, ni la del IMSI.
fn plmn_unexpected(observed: &str, home: Option<&str>, imsi: Option<&str>, lab: &[String]) -> bool {
    !observed.is_empty() && !expected_plmns(home, imsi, lab).iter().any(|p| p == observed)
}

/// Ejecuta un comando AT por oFono y devuelve la respuesta.
fn at_cmd(cmd: &str) -> String {
    let out = Command::new("busctl")
        .args(["call", "org.ofono", "/ril_0", "org.ofono.FuriLabs.AT", "SendCommand", "s", cmd])
        .output();
    match out {
        Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
        Err(_) => String::new(),
    }
}

/// +CEREG: 3,1,"0001","00000E00",7,0,0  -> (stat, tac, cell, act)
fn parse_cereg(s: &str) -> Option<(u8, String, String, u8)> {
    let i = s.find("+CEREG:")?;
    let rest = &s[i + 7..];
    let parts: Vec<String> = rest
        .split(',')
        .map(|p| p.trim().trim_matches(|c| c == '"' || c == '\\' || c == '\r' || c == '\n').to_string())
        .collect();
    if parts.len() < 5 {
        return None;
    }
    Some((parts[1].parse().ok()?, parts[2].clone(), parts[3].clone(), parts[4].parse().ok()?))
}

/// +COPS: 0,2,"21407",7 -> (plmn, act)
fn parse_cops(s: &str) -> Option<(String, u8)> {
    let i = s.find("+COPS:")?;
    let rest = &s[i + 6..];
    let parts: Vec<String> = rest
        .split(',')
        .map(|p| p.trim().trim_matches(|c| c == '"' || c == '\\' || c == '\r' || c == '\n').to_string())
        .collect();
    if parts.len() < 4 {
        return None;
    }
    let plmn = parts[2].to_string();
    let act = parts[3].split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()?;
    Some((plmn, act))
}

/// Generación de red según el `<AcT>` de +COPS (3GPP TS 27.007).
fn tech_gen(act: u8) -> Option<u8> {
    match act {
        0 | 1 | 3 | 8 => Some(2),  // GSM, GSM compact, EGPRS, EC-GSM-IoT
        2 | 4 | 5 | 6 => Some(3),  // UTRAN, HSDPA, HSUPA, HSPA
        7 | 9 | 10 => Some(4),     // E-UTRAN, NB-S1, E-UTRA con 5GC
        11 | 12 | 13 => Some(5),   // NR con 5GC, NG-RAN, EN-DC (NSA)
        _ => None,
    }
}

/// MV-04: bajada de 4G/5G a 3G o 2G (a 2G, sin autenticación mutua, es lo
/// que fuerza un IMSI catcher). De 5G a 4G es normal y no cuenta. Devuelve la
/// generación nueva si hay que alertar.
fn downgrade(prev_act: u8, act: u8) -> Option<u8> {
    match (tech_gen(prev_act)?, tech_gen(act)?) {
        (p, n) if p >= 4 && n <= 3 => Some(n),
        _ => None,
    }
}

/// Hora local ISO 8601 con el desfase real (horario de verano incluido). Sin
/// crate libc no hay localtime_r, así que se pregunta a `date`; las alertas
/// son pocas y con dedupe. Si `date` falla, UTC calculada a mano.
fn now_iso() -> String {
    if let Ok(o) = Command::new("date").arg("+%Y-%m-%dT%H:%M:%S%:z").output() {
        let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
        if o.status.success() && s.len() == 25 {
            return s;
        }
    }
    let t = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
    let days = t / 86400;
    let rem = t % 86400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // fecha civil (algoritmo de Howard Hinnant)
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}+00:00", y, mo, d, h, m, s)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Cuerpo y urgencia de la notificación de escritorio según la alerta: las
/// LPP llevan el texto fijo de siempre; el resto, su propio detalle. Urgencia
/// freedesktop (byte): 2 crítica, 1 normal.
fn notification(key: &str, severity: &str, text: &str) -> (String, u8) {
    let body = if key.starts_with("lpp.") {
        "Petición LPP recibida en el módem".to_string()
    } else {
        text.chars().take(160).collect()
    };
    (body, if severity == "critical" { 2 } else { 1 })
}

fn notify(title: &str, body: &str, urgency: u8) {
    let hints = format!("{{\"urgency\": <byte {urgency}>}}");
    let _ = Command::new("gdbus")
        .args(["call", "--session", "--dest", "org.freedesktop.Notifications",
               "--object-path", "/org/freedesktop/Notifications",
               "--method", "org.freedesktop.Notifications.Notify",
               "FuriModem IDS", "0", "dialog-warning", title, body,
               "[]", hints.as_str(), "10000"])
        .output();
}

fn recent(key: &str, window: u64) -> bool {
    use std::collections::HashMap;
    use std::sync::Mutex;
    static LAST: Mutex<Option<HashMap<String, u64>>> = Mutex::new(None);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let mut guard = LAST.lock().unwrap();
    let map = guard.get_or_insert_with(HashMap::new);
    if let Some(prev) = map.get(key) {
        if now.saturating_sub(*prev) < window {
            return true;
        }
    }
    map.insert(key.to_string(), now);
    false
}

fn write_alert(key: &str, title: &str, severity: &str, tag: &str, text: &str, do_notify: bool) {
    let line = format!(
        "{{\"ts\":\"{}\",\"key\":\"{}\",\"title\":\"{}\",\"severity\":\"{}\",\"tag\":\"{}\",\"text\":\"{}\"}}\n",
        now_iso(), key, json_escape(title), severity, json_escape(tag),
        json_escape(&text.chars().take(400).collect::<String>())
    );
    let path = if TEST_MODE.load(Ordering::Relaxed) {
        "/tmp/ids-selftest.jsonl".to_string()
    } else {
        format!("{}/ids.jsonl", data_dir())
    };
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = f.write_all(line.as_bytes());
    }
    print!("{}", line);
    use std::io::Write as _;
    let _ = std::io::stdout().flush();
    if do_notify {
        let (body, urgency) = notification(key, severity, text);
        notify(title, &body, urgency);
    }
}

fn emit(rule: &Rule, tag: &str, text: &str) {
    write_alert(rule.key, rule.title, rule.severity, tag, text, rule.notify);
}

fn open_logd(buf_id: u32) -> Option<RawFd> {
    unsafe {
        let fd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
        if fd < 0 {
            return None;
        }
        let mut addr = [0u8; 110];
        addr[0] = AF_UNIX as u8;
        addr[1] = 0;
        let path = LOGDR.as_bytes();
        addr[2..2 + path.len()].copy_from_slice(path);
        if connect(fd, addr.as_ptr(), 110) != 0 {
            close(fd);
            return None;
        }
        let mut req = [0u8; 32];
        req[1] = 28; // hdr_size
        req[28..32].copy_from_slice(&buf_id.to_le_bytes());
        if send(fd, req.as_ptr(), 32, 0) < 0 {
            close(fd);
            return None;
        }
        Some(fd)
    }
}

/// Monitor de PLMN y tecnología por AT (catálogo MV-04, RF-02).
fn spawn_at_monitor() {
    std::thread::spawn(|| {
        let extra = extra_plmns();
        // La SIM se lee cuando hace falta y hasta tener el home PLMN: al
        // arrancar, oFono puede no haberla leído todavía.
        let mut sim = Sim::default();
        let mut last_act: Option<u8> = None;
        loop {
            let cops = at_cmd("AT+COPS?");
            let cereg = at_cmd("AT+CEREG?");
            if let Some((plmn, act)) = parse_cops(&cops) {
                let cereg_info = parse_cereg(&cereg);
                let cell = cereg_info.as_ref().map(|c| format!("{}/{}", c.1, c.2)).unwrap_or_default();
                let tac = cereg_info.as_ref().map(|c| c.1.clone()).unwrap_or_default();

                // RF-02: PLMN que no es extra (FMD_PLMNS), ni la de casa, ni la del
                // IMSI, y que la SIM tampoco da por equivalente (oFono la
                // marcaría "registered", como un OMV sobre la red de otro).
                // Aviso (naranja), no crítico: también es roaming normal; una
                // vez al día por PLMN.
                if sim.home.is_none() && !plmn.is_empty() && !extra.contains(&plmn) {
                    let s = sim_info();
                    if s.home.is_some() || s.imsi_pref.is_some() {
                        sim = s;
                    }
                }
                let (home, imsi) = (sim.home.as_deref(), sim.imsi_pref.as_deref());
                if plmn_unexpected(&plmn, home, imsi, &extra) && net_status() != "registered"
                    && !recent(&format!("rf.unexpected_plmn:{plmn}"), 86400)
                {
                    write_alert("rf.unexpected_plmn", "PLMN no esperada (roaming o gNB falso)",
                                "warning", "at", &format!("plmn={plmn} tac={tac} cell={cell} permitidas={}",
                                expected_plmns(home, imsi, &extra).join(",")), true);
                }
                // MV-04: bajada a 3G/2G desde 4G/5G; notifica sólo la de 2G
                if let Some(gen) = last_act.and_then(|prev| downgrade(prev, act)) {
                    if !recent("mv.downgrade", 600) {
                        write_alert("mv.downgrade", &format!("Bajada a {gen}G"), "warning", "at",
                                    &format!("act {} -> {act} plmn={plmn} tac={tac} cell={cell}",
                                             last_act.unwrap_or_default()), gen == 2);
                    }
                }
                last_act = Some(act);
            }
            std::thread::sleep(std::time::Duration::from_secs(30));
        }
    });
}

/// LP-01: peticiones LPP frecuentes (ventana de 1 h).
fn lpp_rate_bump() -> usize {
    static TIMES: std::sync::Mutex<Vec<u64>> = std::sync::Mutex::new(Vec::new());
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let mut t = TIMES.lock().unwrap();
    t.push(now);
    t.retain(|x| now.saturating_sub(*x) < 3600);
    t.len()
}

/// Coincidencia de una regla: dedupe por clave y, si es una petición LPP,
/// cuenta para LP-01 (peticiones frecuentes), venga de logd o de DHL.
fn fire(r: &Rule, tag: &str, text: &str) {
    if recent(r.key, r.window) {
        return;
    }
    emit(r, tag, text);
    EVENTS.fetch_add(1, Ordering::Relaxed);
    if r.key == "lpp.request" {
        let n = lpp_rate_bump();
        if n >= LPP_FREQ_MIN && !recent("lp.frequent", 3600) {
            write_alert("lp.frequent", "Peticiones LPP frecuentes", "critical", "lpp",
                        &format!("{n} peticiones en la última hora"), true);
        }
    }
}

/// Segunda señal LPP: las trazas LPP_* del plano de control, ya decodificadas
/// del .muxz. Sigue el fichero más reciente desde el final (el historial
/// puede ser de cientos de MB y no interesa para un IDS).
fn spawn_dhl_monitor() {
    std::thread::spawn(|| {
        use furimodem::{mdlog, records, MuxzReader};
        let mut cur: Option<(std::path::PathBuf, MuxzReader)> = None;
        let mut idle = 0u32;
        loop {
            idle += 1;
            let newest = mdlog::newest_log();
            let cambiar = match (&cur, &newest) {
                (None, Some(_)) => true,
                (Some((p, _)), Some(n)) => idle % 5 == 0 && p != n,
                _ => false,
            };
            if cambiar {
                if let Some(p) = &newest {
                    if let Some(mut r) = MuxzReader::open(p.to_str().unwrap_or("")) {
                        r.drain();
                        cur = Some((p.clone(), r));
                    }
                }
            }
            let mut advanced = false;
            if let Some((_, r)) = cur.as_mut() {
                while let Some(block) = r.next_block() {
                    advanced = true;
                    for rec in records(&block) {
                        if rec.text.is_empty() {
                            continue;
                        }
                        DHL_SEEN.fetch_add(1, Ordering::Relaxed);
                        for rule in RULES {
                            if rule_matches(rule, &rec.text) {
                                fire(rule, "dhl", &rec.text);
                            }
                        }
                    }
                }
            }
            if !advanced {
                std::thread::sleep(std::time::Duration::from_secs(2));
            }
        }
    });
}

/// logd por socket. Payload de cada registro: `u8 prioridad | tag NUL |
/// mensaje NUL` (no es `[len][tag]`). Los buffers vienen mezclados (RIL +
/// hwcomposer + audio…): se descarta por tag, no por id de buffer.
fn logd_loop() {
    let fd = match open_logd(0) {
        Some(f) => f,
        None => {
            eprintln!("no se pudo abrir {}", LOGDR);
            std::process::exit(2);
        }
    };
    let mut buf = vec![0u8; 65536];
    loop {
        let n = unsafe { recv(fd, buf.as_mut_ptr(), buf.len(), 0) };
        if n <= 0 {
            continue;
        }
        let n = n as usize;
        if n < 28 {
            continue;
        }
        let hsz = u16::from_le_bytes([buf[2], buf[3]]) as usize;
        let ln = u16::from_le_bytes([buf[0], buf[1]]) as usize;
        if hsz + ln > n || ln < 3 {
            continue;
        }
        let msg = &buf[hsz..hsz + ln];
        if msg[0] > 7 {
            continue; // no es una prioridad: registro binario
        }
        let z = match msg[1..].iter().position(|&b| b == 0) {
            Some(z) => z + 1,
            None => continue,
        };
        let tag = String::from_utf8_lossy(&msg[1..z]).to_string();
        if NOISE_TAGS.contains(&tag.as_str()) {
            continue;
        }
        let text = String::from_utf8_lossy(&msg[z + 1..]).trim_end_matches(['\0', '\n']).to_string();
        for r in RULES {
            if rule_matches(r, &text) {
                fire(r, &tag, &text);
            }
        }
    }
}

fn rule_matches(r: &Rule, text: &str) -> bool {
    if !text.contains(r.needle) {
        return false;
    }
    if let Some(a) = r.also {
        if !text.contains(a) {
            return false;
        }
    }
    if let Some(e) = r.exclude {
        if text.contains(e) {
            return false;
        }
    }
    true
}

fn run_tests() -> i32 {
    let cases: &[(&str, &str, bool)] = &[
        ("lpp.request",
         "[agps][n][AGPS] [MNL] write  agps_open_gps_req  open_type=48 requestor_type=3 requestor_id=Mediatek Modem emergency_call=0",
         true),
        ("lpp.request",
         "[agps][n][AGPS] [MNL] write  agps_open_gps_req  open_type=48 requestor_type=3 requestor_id=Mediatek Modem emergency_call=1",
         false),
        ("lpp.request",
         "[agps][n][AGPS] [MNL] write  agps_open_gps_req  open_type=8 requestor_type=1 requestor_id=com.android.gpstest",
         false),
        ("lpp.request", "LPP_LOC_PRECHECK_COMMON_REQUEST_LOCATION_INFORMATION trans_id=1", true),
        // intercambio de capacidades: rutina, no es una petición de ubicación
        ("lpp.request",
         "[agps][n][task] lpp  rcv src=[MOD_LPP_CP] dest=[MOD_LPP_UP] msg=[MSG_ID_LPP_LBS_CAPABILITY_UPDATE_REQ]",
         false),
        ("lpp.request", "[agps] something else entirely", false),
        ("sec.auth_fail", "EMM_SEND_AUTHENTICATION_FAILURE cause=MAC failure", true),
    ];
    let mut fail = 0;
    for (key, text, want) in cases {
        let got = RULES.iter().filter(|r| r.key == *key).any(|r| rule_matches(r, text));
        if got != *want {
            println!("FAIL {} -> {} (esperado {})", key, got, want);
            fail += 1;
        }
    }
    if fail == 0 { println!("ok: {} casos", cases.len()); }
    fail
}

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--test") {
        std::process::exit(run_tests());
    }
    if args.iter().any(|a| a == "--self-test") {
        TEST_MODE.store(true, Ordering::Relaxed);
        let r = &RULES[0];
        emit(r, "gps", "[agps][n][AGPS] [MNL] write  agps_open_gps_req  open_type=48 requestor_type=3 requestor_id=Mediatek Modem emergency_call=0");
        return Ok(());
    }
    // Un solo IDS (este u otro, p. ej. lppguard-ids): dos a la vez duplican
    // cada alerta, el sondeo AT y las notificaciones. El cerrojo dura lo que
    // el proceso; también con --once, que escribe alertas como el servicio.
    let _lock = match idslock::acquire("fmd-ids") {
        Ok(idslock::Lock::Mine(f)) => Some(f),
        Ok(idslock::Lock::Held(h)) => {
            eprintln!("ya hay un IDS en marcha: {h}");
            std::process::exit(idslock::EXIT_HELD);
        }
        // sin cerrojo usable (raro: sin XDG_RUNTIME_DIR y /tmp ocupado por
        // otro usuario) el IDS funciona igual; sólo no se protege de duplicados
        Err(e) => {
            eprintln!("aviso: sin cerrojo de instancia única ({}): {e}", idslock::lock_path().display());
            None
        }
    };
    let _ = std::fs::create_dir_all(data_dir());
    spawn_at_monitor();
    spawn_dhl_monitor();
    // --once N: las dos fuentes durante N segundos y salir con el recuento
    if let Some(secs) = args.iter().position(|a| a == "--once")
        .and_then(|i| args.get(i + 1)).and_then(|v| v.parse::<u64>().ok())
    {
        std::thread::spawn(logd_loop);
        std::thread::sleep(std::time::Duration::from_secs(secs));
        println!("eventos: {} · registros DHL examinados: {}",
                 EVENTS.load(Ordering::Relaxed), DHL_SEEN.load(Ordering::Relaxed));
        return Ok(());
    }
    logd_loop();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Una PLMN extra cualquiera (00101 es la de pruebas de 3GPP).
    fn extra() -> Vec<String> {
        vec!["00101".to_string()]
    }

    /// Forma de la salida de `busctl call org.ofono /ril_0
    /// org.ofono.SimManager GetProperties` (IMSI e ICCID inventados).
    const BUSCTL_SIM: &str = "a{sv} 14 \"Present\" b true \"SubscriberIdentity\" s \"214070123456789\" \
        \"CardIdentifier\" s \"8934071234567890123\" \"ServiceProviderName\" s \"Movistar\" \
        \"MobileCountryCode\" s \"214\" \"MobileNetworkCode\" s \"07\" \"SubscriberNumbers\" as 0 \
        \"ServiceNumbers\" a{ss} 0 \"PinRequired\" s \"none\" \"LockedPins\" as 0 \
        \"Retries\" a{sy} 4 \"pin\" 3 \"pin2\" 3 \"puk\" 10 \"puk2\" 10 \"FixedDialing\" b false \
        \"BarredDialing\" b false \"PreferredLanguages\" as 2 \"es\" \"en\"\n";

    #[test]
    fn parse_sim_busctl() {
        let sim = parse_sim(BUSCTL_SIM);
        assert_eq!(sim.home.as_deref(), Some("21407"));
        assert_eq!(sim.imsi_pref.as_deref(), Some("214070"));
        // el IMSI completo no se guarda
        assert!(!format!("{sim:?}").contains("214070123456789"));

        // MNC de 3 cifras
        let sim = parse_sim("a{sv} 3 \"SubscriberIdentity\" s \"310260987654321\" \
                             \"MobileCountryCode\" s \"310\" \"MobileNetworkCode\" s \"260\"\n");
        assert_eq!(sim.home.as_deref(), Some("310260"));
        assert_eq!(sim.imsi_pref.as_deref(), Some("310260"));

        // sin SIM, SIM aún sin leer o busctl sin salida
        assert_eq!(parse_sim("a{sv} 1 \"Present\" b false\n"), Sim::default());
        assert_eq!(parse_sim("a{sv} 2 \"Present\" b true \"PinRequired\" s \"none\"\n"), Sim::default());
        assert_eq!(parse_sim(""), Sim::default());
    }

    /// Los tres casos del TODO: home PLMN, PLMN del IMSI y PLMN ajena.
    #[test]
    fn rf02_home_imsi_ajena() {
        let imsi = Some("214070123456789");
        // home PLMN
        assert!(!plmn_unexpected("21407", Some("21407"), imsi, &extra()));
        // PLMN del IMSI: sin home PLMN (oFono no da MCC/MNC) o con otro distinto
        assert!(!plmn_unexpected("21407", None, imsi, &extra()));
        assert!(!plmn_unexpected("21403", Some("21407"), Some("214031234567890"), &extra()));
        // PLMN ajena
        assert!(plmn_unexpected("21401", Some("21407"), imsi, &extra()));
        assert!(plmn_unexpected("21401", None, imsi, &extra()));
        assert!(plmn_unexpected("21401", None, None, &extra()));
    }

    #[test]
    fn rf02_mnc_3_cifras() {
        let imsi = Some("310260987654321");
        assert!(!plmn_unexpected("310260", Some("310260"), imsi, &extra()));
        assert!(!plmn_unexpected("310260", None, imsi, &extra()));
        // con el home PLMN se sabe que el MNC es de 3: el prefijo de 5 no vale
        assert!(plmn_unexpected("31026", Some("310260"), imsi, &extra()));
        // y al revés: MNC de 2, el sexto dígito ya es del MSIN
        assert!(plmn_unexpected("214070", Some("21407"), Some("214070123456789"), &extra()));
        assert!(plmn_unexpected("310410", Some("310260"), imsi, &extra()));
    }

    #[test]
    fn rf02_extra_y_sin_config() {
        assert!(!plmn_unexpected("00101", Some("21407"), Some("214070123456789"), &extra()));
        assert!(!plmn_unexpected("00101", None, None, &extra()));
        let dos = vec!["00101".to_string(), "00102".to_string()];
        assert!(!plmn_unexpected("00102", None, None, &dos));
        assert!(plmn_unexpected("00102", None, None, &extra()));
        // sin FMD_PLMNS no hay ninguna red de confianza aparte de la SIM
        assert!(plmn_unexpected("00101", Some("21407"), Some("214070123456789"), &[]));
        assert!(!plmn_unexpected("21407", Some("21407"), None, &[]));
        // COPS sin PLMN (no registrado): nada que comparar
        assert!(!plmn_unexpected("", None, None, &extra()));
    }

    #[test]
    fn mv04_bajadas() {
        // 5G (SA o NSA) / 4G -> 2G o 3G: alerta con la generación nueva
        assert_eq!(downgrade(7, 0), Some(2));
        assert_eq!(downgrade(13, 2), Some(3));
        assert_eq!(downgrade(11, 3), Some(2));
        // 5G -> 4G y 4G <-> 5G NSA son normales
        assert_eq!(downgrade(11, 7), None);
        assert_eq!(downgrade(13, 7), None);
        assert_eq!(downgrade(7, 13), None);
        // ya estaba en 3G, o AcT desconocido
        assert_eq!(downgrade(2, 0), None);
        assert_eq!(downgrade(7, 99), None);
    }

    #[test]
    fn reglas_una_clave_por_hecho() {
        let keys: std::collections::BTreeSet<&str> = RULES.iter().map(|r| r.key).collect();
        assert_eq!(keys.into_iter().collect::<Vec<_>>(), ["lpp.request", "sec.auth_fail"]);
        // reglas con la misma clave comparten título, severidad y ventana
        for r in RULES {
            let first = RULES.iter().find(|x| x.key == r.key).unwrap();
            assert_eq!((r.title, r.severity, r.notify, r.window),
                       (first.title, first.severity, first.notify, first.window));
        }
    }

    #[test]
    fn notificacion_segun_alerta() {
        let (b, u) = notification("lpp.msg", "critical", "rcv MSG_ID_LPP_REQUEST_LOCATION_INFO");
        assert_eq!((b.as_str(), u), ("Petición LPP recibida en el módem", 2));
        let (b, u) = notification("rf.unexpected_plmn", "warning", "plmn=21401 tac=0001 cell=x");
        assert_eq!((b.as_str(), u), ("plmn=21401 tac=0001 cell=x", 1));
    }

    #[test]
    fn now_iso_formato() {
        let t = now_iso();
        assert_eq!(t.len(), 25, "{t}");
        assert_eq!(&t[10..11], "T");
        assert!(t[19..].starts_with('+') || t[19..].starts_with('-'), "{t}");
    }

    /// El texto de la alerta lleva las PLMN esperadas: del IMSI sólo MCC+MNC.
    #[test]
    fn rf02_texto_sin_imsi_completo() {
        let v = expected_plmns(Some("21407"), Some("214070123456789"), &extra());
        assert_eq!(v, ["00101", "21407"]);
        let v = expected_plmns(None, Some("214070123456789"), &extra());
        assert_eq!(v, ["00101", "21407", "214070"]);
        assert!(v.iter().all(|p| p.len() <= 6));
    }
}
