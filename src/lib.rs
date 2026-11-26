//! furimodem - núcleo compartido: muxz/snappy, troceado DHL 2.0 y clasificación.
//!
//! Sin dependencias externas (sólo std) para poder compilar sin red.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

pub mod decode;
pub mod mdlog;
pub mod netinfo;
pub mod gnss;
pub mod logcfg;
pub mod idslock;

pub const MUXZ_MAGIC: &[u8; 4] = b"MUZ\x1a";
pub const DHL_MAGIC: &[u8; 3] = b"\x01\xf8\xf9";

// ---------------------------------------------------------------- snappy
pub fn snappy_decompress(data: &[u8]) -> Option<Vec<u8>> {
    let mut i = 0usize;
    let mut ulen: usize = 0;
    let mut shift = 0u32;
    loop {
        if i >= data.len() {
            return None;
        }
        let b = data[i];
        i += 1;
        ulen |= ((b & 0x7f) as usize) << shift;
        if b & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift > 32 {
            return None;
        }
    }
    let mut out: Vec<u8> = Vec::with_capacity(ulen);
    while i < data.len() {
        let tag = data[i];
        i += 1;
        match tag & 3 {
            0 => {
                let mut ln = (tag >> 2) as usize + 1;
                if ln > 60 {
                    let extra = ln - 60;
                    if i + extra > data.len() {
                        return None;
                    }
                    let mut v = 0usize;
                    for k in 0..extra {
                        v |= (data[i + k] as usize) << (8 * k);
                    }
                    ln = v + 1;
                    i += extra;
                }
                if i + ln > data.len() {
                    return None;
                }
                out.extend_from_slice(&data[i..i + ln]);
                i += ln;
            }
            1 => {
                let ln = ((tag >> 2) & 7) as usize + 4;
                if i >= data.len() {
                    return None;
                }
                let off = (((tag >> 5) as usize) << 8) | data[i] as usize;
                i += 1;
                copy_back(&mut out, off, ln)?;
            }
            2 => {
                let ln = (tag >> 2) as usize + 1;
                if i + 2 > data.len() {
                    return None;
                }
                let off = data[i] as usize | ((data[i + 1] as usize) << 8);
                i += 2;
                copy_back(&mut out, off, ln)?;
            }
            _ => {
                let ln = (tag >> 2) as usize + 1;
                if i + 4 > data.len() {
                    return None;
                }
                let off = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]) as usize;
                i += 4;
                copy_back(&mut out, off, ln)?;
            }
        }
    }
    Some(out)
}

fn copy_back(out: &mut Vec<u8>, off: usize, len: usize) -> Option<()> {
    if off == 0 || off > out.len() {
        return None;
    }
    let start = out.len() - off;
    for k in 0..len {
        let b = out[start + k];
        out.push(b);
    }
    Some(())
}

// ---------------------------------------------------------------- muxz
pub struct MuxzReader {
    f: File,
    pos: u64,
    started: bool,
}

impl MuxzReader {
    pub fn open(path: &str) -> Option<Self> {
        let f = File::open(path).ok()?;
        Some(MuxzReader { f, pos: 0, started: false })
    }

    /// Offset del siguiente bloque (para medir cuánto retraso llevamos).
    pub fn position(&self) -> u64 {
        self.pos
    }

    /// Descarta todo lo que ya hay en el fichero (para empezar "en vivo").
    pub fn drain(&mut self) -> usize {
        let mut n = 0;
        while self.next_block().is_some() {
            n += 1;
        }
        n
    }

    /// Siguiente bloque Snappy ya descomprimido.
    pub fn next_block(&mut self) -> Option<Vec<u8>> {
        if !self.started {
            let mut head = [0u8; 4];
            self.f.seek(SeekFrom::Start(0)).ok()?;
            self.f.read_exact(&mut head).ok()?;
            if &head != MUXZ_MAGIC {
                return None;
            }
            let mut off = 4u64;
            loop {
                let mut hdr = [0u8; 3];
                self.f.seek(SeekFrom::Start(off)).ok()?;
                if self.f.read_exact(&mut hdr).is_err() {
                    return None;
                }
                let ty = hdr[0];
                let ln = u16::from_le_bytes([hdr[1], hdr[2]]) as u64;
                off += 3 + ln;
                if ty == 0 {
                    break;
                }
            }
            self.pos = off;
            self.started = true;
        }
        let mut hdr = [0u8; 6];
        self.f.seek(SeekFrom::Start(self.pos)).ok()?;
        if self.f.read_exact(&mut hdr).is_err() {
            return None;
        }
        let clen = u32::from_le_bytes([hdr[3], hdr[4], hdr[5], 0]) as usize;
        let mut comp = vec![0u8; clen];
        if self.f.read_exact(&mut comp).is_err() {
            return None;
        }
        self.pos += 6 + clen as u64;
        snappy_decompress(&comp)
    }
}

// ---------------------------------------------------------------- DHL
#[derive(Debug, Clone)]
pub struct Record {
    pub offset: usize,
    pub length: usize,
    pub text: String,
    /// Trace ID (u32 LE justo tras el magic `01 f8 f9`), si el registro lo trae.
    pub id: Option<u32>,
    /// Payload crudo del registro (recortado a [`PAYLOAD_MAX`] bytes).
    pub payload: Vec<u8>,
}

/// Tope de bytes de payload que se conserva por registro (para el hex del detalle).
pub const PAYLOAD_MAX: usize = 1024;

fn printable_runs(payload: &[u8], max: usize) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut cur = Vec::new();
    for &b in payload {
        if (0x20..0x7f).contains(&b) {
            cur.push(b);
        } else {
            if cur.len() >= 5 {
                out.push(String::from_utf8_lossy(&cur).to_string());
                if out.len() >= max {
                    return out.join(" | ");
                }
            }
            cur.clear();
        }
    }
    if cur.len() >= 5 {
        out.push(String::from_utf8_lossy(&cur).to_string());
    }
    out.join(" | ")
}

/// Trocea el stream en registros DHL 2.0: `0x15 | u32 len | payload(01 f8 f9 ...)`.
pub fn records(buf: &[u8]) -> Vec<Record> {
    let mut out = Vec::new();
    let n = buf.len();
    let mut i = 0usize;
    while i + 9 <= n {
        if buf[i] == 0x15 {
            let ln = u32::from_le_bytes([buf[i + 1], buf[i + 2], buf[i + 3], buf[i + 4]]) as usize;
            if (5..=8192).contains(&ln) && i + ln <= n && &buf[i + 5..i + 8] == DHL_MAGIC {
                let payload = &buf[i + 5..i + ln];
                let id = if payload.len() >= 7 {
                    Some(u32::from_le_bytes([payload[3], payload[4], payload[5], payload[6]]))
                } else {
                    None
                };
                #[cfg(feature = "tracedb")]
                let text = decode::decode_text(payload, id.and_then(tracedb::name))
                    .unwrap_or_else(|| printable_runs(payload, 3));
                #[cfg(not(feature = "tracedb"))]
                let text = printable_runs(payload, 3);
                out.push(Record {
                    offset: i,
                    length: payload.len(),
                    text,
                    id,
                    payload: payload[..payload.len().min(PAYLOAD_MAX)].to_vec(),
                });
                i += ln;
                continue;
            }
        }
        i += 1;
    }
    out
}

// ---------------------------------------------------------------- base de trazas
#[cfg(feature = "tracedb")]
pub mod tracedb {
    static DB: &[u8] = include_bytes!("trace_db.bin");

    pub const FAMS: [&str; 18] = [
        "EMM", "ESM", "NAS", "RRC", "NRRC", "LPP", "SIM", "IMS", "CS", "DATA",
        "L2", "PHY", "AT", "STK", "GNSS", "SYS", "MISC", "MISC",
    ];

    fn u32_at(o: usize) -> u32 {
        u32::from_le_bytes([DB[o], DB[o + 1], DB[o + 2], DB[o + 3]])
    }

    fn n_ids() -> usize {
        u32_at(4) as usize
    }

    /// Nombre de la traza (búsqueda binaria sobre la tabla ordenada por id).
    pub fn name(id: u32) -> Option<&'static str> {
        let n = n_ids();
        let base = 8usize;
        let (mut lo, mut hi) = (0usize, n);
        while lo < hi {
            let mid = (lo + hi) / 2;
            let cur = u32_at(base + mid * 8);
            if cur == id {
                let off = u32_at(base + mid * 8 + 4) as usize;
                let blob_base = blob_start(n);
                let rest = &DB[blob_base + off..];
                let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                return std::str::from_utf8(&rest[..end]).ok();
            } else if cur < id {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        None
    }

    fn blob_start(n: usize) -> usize {
        // cabecera(8) + pares + n_slots(4) + slots(3 c/u) + len_blob(4)
        let p = 8 + n * 8;
        let n_slots = u32_at(p) as usize;
        p + 8 + n_slots * 3
    }

    /// Código de familia a partir del slot (id >> 16) del módulo.
    pub fn family_code(id: u32) -> u8 {
        let n = n_ids();
        let p = 8 + n * 8;
        let n_slots = u32_at(p) as usize;
        let base = p + 4;
        let slot = (id >> 16) as u16;
        let (mut lo, mut hi) = (0usize, n_slots);
        while lo < hi {
            let mid = (lo + hi) / 2;
            let cur = u16::from_le_bytes([DB[base + mid * 3], DB[base + mid * 3 + 1]]);
            if cur == slot {
                return DB[base + mid * 3 + 2];
            } else if cur < slot {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        10
    }

    pub fn family(id: u32) -> &'static str {
        FAMS[family_code(id) as usize]
    }
}

// ---------------------------------------------------------------- render
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Info,
    Warn,
    Error,
}

pub struct Rendered {
    pub id: Option<u32>,
    pub name: Option<String>,
    pub family: &'static str,
    pub severity: Severity,
    pub text: String,
}

fn family_from_text(text: &str) -> &'static str {
    let low = text.to_lowercase();
    if low.contains("lpp") || low.contains("agnss") || low.contains("otdoa") {
        "LPP"
    } else if low.contains("nr_rrc") || low.contains("nrrc") {
        "NRRC"
    } else if low.contains("rrc") {
        "RRC"
    } else if low.contains("esm") {
        "ESM"
    } else if low.contains("emm") || low.contains("nas") {
        "EMM"
    } else if low.contains("sim") || low.contains("usim") {
        "SIM"
    } else {
        "MISC"
    }
}

fn severity_of(name: Option<&str>, text: &str) -> Severity {
    let mut hay = text.to_lowercase();
    if let Some(n) = name {
        hay.push(' ');
        hay.push_str(&n.to_lowercase());
    }
    if ["fail", "error", "reject", "abort", "timeout", "denied", "rlf",
        "cannot", "lost", "unexpected", "not_found"].iter().any(|w| hay.contains(w)) {
        Severity::Error
    } else if ["warn", "retry", "discard", "barred", "congest"].iter().any(|w| hay.contains(w)) {
        Severity::Warn
    } else {
        Severity::Info
    }
}

/// ¿Merece destacarse (negrita)? Registro, autenticación, handover, LPP.
pub fn is_relevant(name: &str) -> bool {
    let n = name.to_uppercase();
    ["ATTACH", "REGISTRATION", "AUTH", "SECURITY", "HANDOVER", "LPP",
     "REJECT", "FAIL", "SUSPEND", "RESUME", "DETACH", "PDN", "BEARER"]
        .iter().any(|w| n.contains(w))
}

pub fn render(rec: &Record) -> Rendered {
    #[cfg(feature = "tracedb")]
    let (name, family) = match rec.id {
        Some(id) => (tracedb::name(id).map(|s| s.to_string()), tracedb::family(id)),
        None => (None, family_from_text(&rec.text)),
    };
    #[cfg(not(feature = "tracedb"))]
    let (name, family): (Option<String>, &'static str) = (None, family_from_text(&rec.text));

    let severity = severity_of(name.as_deref(), &rec.text);
    Rendered { id: rec.id, name, family, severity, text: rec.text.clone() }
}

/// Tokens genéricos que no aportan en una vista compacta.
const FILLER: &[&str] = &["TRACE", "FUNC", "INFO", "STATE", "EVENT", "INTERNAL",
    "GROUP1", "GROUP2", "GROUP3", "GROUP4", "HDLR", "MSG", "REQ", "CNF", "IND",
    "WARNING", "ERROR", "DEBUG"];

/// Abrevia un nombre de traza: quita el módulo inicial y el relleno.
pub fn short_name(name: &str) -> String {
    if name.is_empty() {
        return String::new();
    }
    let toks: Vec<&str> = name.split('_').collect();
    let start = if toks.len() > 2 && toks[0].len() <= 5 { 1 } else { 0 };
    let mut kept: Vec<&str> = toks[start..].iter().copied()
        .filter(|t| !FILLER.contains(t)).collect();
    if kept.is_empty() {
        kept = toks[start..].to_vec();
    }
    if kept.is_empty() {
        kept = toks.clone();
    }
    let mut out = kept.join("_");
    if out.chars().count() > 21 {
        out = out.chars().take(20).collect::<String>() + "…";
    }
    out
}

/// Ruido de bajo valor (estados de sueño/power) que inunda el log.
pub fn is_noise(name: &str, text: &str) -> bool {
    let n = name.to_uppercase();
    let noisy = ["OSTD", "SLEEP", "WAKEUP", "WAKE_UP", "LPM_", "SUSPEND", "SLP_",
                 "IDLE_HINT", "DORMANT", "POWER_STATE", "PWR_STATE", "CLK_OFF",
                 "CLOCK_OFF", "DEEP_IDLE", "LOW_POWER"]
        .iter().any(|k| n.contains(k));
    noisy && !text.to_lowercase().contains("fail")
}

/// Nombres del firmware que no dicen nada al usuario -> descripción legible.
/// Sólo cubre las trazas frecuentes que aparecen en la vista en vivo; el resto
/// se muestra con [`short_name`]. El criterio: qué aporta el registro, no cómo se
/// llama la función C que lo emite.
pub const FRIENDLY: &[(&str, &str)] = &[
    // SBP = Single Binary Platform: lecturas de configuración, no eventos de radio
    ("INFO_SBP_FEATURE", "SBP cfg: consulta de feature"),
    ("INFO_SBP_DATA", "SBP cfg: lectura de dato"),
    ("INFO_SBP_DATA_NOT_DSBP", "SBP cfg: lectura (sin DSBP)"),
    ("INFO_SBP_ID_INFO", "SBP cfg: id de perfil"),
    ("INFO_DSBP_ID_INFO", "SBP cfg: id de perfil dual"),
    ("INFO_L4BSBP_PLMN_ID", "SBP: PLMN de perfil"),
    ("WARNING_L4BSBP_PLMN_ID_NOT_MATCH", "SBP: PLMN no coincide con perfil"),
    ("INFO_L4BSBP_SBP_ID", "SBP: id de perfil"),
    ("INFO_L4BSBP_OPDB_INFO", "SBP: base de perfiles de operador"),
    // Movilidad / reselección (los `com_resel_calc_*` que reportaba el usuario)
    ("MOB_COM_RESEL_CALC_RSRP", "Reselección: RSRP calculado"),
    ("MOB_COM_RESEL_CALC_RSRQ", "Reselección: RSRQ calculado"),
    ("MOB_COM_RESEL_CALC_SRXLEV", "Reselección: S RxLev calculado"),
    ("MOB_CJDG_RESEL_CRITERIA", "Reselección: criterio S evaluado"),
    ("MOB_CJDG_RESEL_CRITERIA_FAIL_LOW_PRIO_S_R", "Reselección: falla criterio S (prio baja)"),
    ("MOB_CJDG_RESEL_PARAM_1", "Reselección: parámetros"),
    ("MOB_CJDG_RESEL_CSD_CRITERIA_NOT_ENABLE", "Reselección: CSD no habilitado"),
    ("MOB_CJDG_RESEL_PREFER_ENDC_ENH_STATUS", "Reselección: preferencia EN-DC"),
    ("MOB_CJDG_VIDLE_CUSTOM_RESEL_DEBUG", "Reselección: traza de depuración"),
    ("MOB_MMC_LTE_PREFER_IN_VIDLE_STATUS", "Movilidad: preferencia LTE en idle"),
    ("MOB_COM_DISABLE_ENDC_PREFER_WHEN_ENDC_DEACTIVATE_STATUS", "Movilidad: EN-DC off al desactivar"),
    ("MOB_IMMC_DISABLE_NR_SA", "Movilidad: NR SA deshabilitado"),
    ("MOB_MRM_NCELL_STATUS", "Medidas: estado de celdas vecinas"),
    // Medidas L1 / bandas (ruido periódico)
    ("MRS_EAS_EARFCN_BAND_MAPPING", "Bandas: mapeo EARFCN→banda"),
    ("MRS_EAS_TFO_CELL_GET", "Bandas: celda TFO"),
    ("ICD_GET_CH_MASK", "RF: máscara de canales"),
    ("DSP_SLEEP_FLOW_DEACTIVATE", "DSP: salir del sueño"),
    ("LS_EMI_RLS", "EMI: release"),
    ("LS_EMI_STA", "EMI: status"),
    ("GP4_MEAS_ABS_TIME_CHECK", "L1: chequeo de tiempo absoluto"),
    ("GP1_MEAS_ADD_MEAS_CELL", "L1: añadir celda a medir"),
    ("PUBLIC_MEAS_L1_FILTERING_RLT", "L1: filtrado RLT"),
    ("GP1_EL1C_INT_Q", "L1: cola de interrupciones"),
    // NR / RRC
    ("NRRC_TRACE_NR_RAT_SUPPORT_INFO", "NR: RATs soportadas (cfg)"),
    ("NRRC_TRACE_ENDC_ENABLED", "NR: EN-DC habilitado (cfg)"),
    ("NRRC_TRACE_VG_OPTION", "NR: opciones de voz (cfg)"),
    ("ERRC_COMMON_NAS_UE_CAPABILITY_INFO", "RRC: capacidades del UE"),
];

/// Descripción legible de una traza, si la conocemos.
pub fn describe(name: &str) -> Option<&'static str> {
    FRIENDLY.iter().find(|(k, _)| *k == name).map(|(_, v)| *v)
}

/// Etiqueta corta para la lista: descripción conocida o nombre abreviado.
pub fn label(name: &str) -> String {
    match describe(name) {
        Some(d) => d.to_string(),
        None => short_name(name),
    }
}

/// ¿Es "charla" de configuración/medida que no aporta en la vista en vivo?
///
/// Criterio (documentado en el README):
///  * SBP (*Single Binary Platform*): el módem consulta su configuración por
///    cada feature/dato; `sbp_query_md_feature_data_by_ps()` emite
///    `INFO_SBP_DATA` en cada consulta que cambia de feature, y
///    `INFO_SBP_FEATURE` en cada consulta de feature. No es tráfico de usuario
///    ni un evento de radio: es la lectura de la tabla de config.
///  * Medidas L1 (GP1/GP2/GP3/GP4_MEAS, MRS_EAS, ICD_, DSP_SLEEP): contadores
///    periódicos del PHY, sin argumentos.
///  * Volcados de estado sin argumentos (`*_STATUS`, `*_INFO`, `*_DEBUG`,
///    `*_CALC_*`, `*_PARAM_1`, `TRACE_*_ENABLED`): latidos periódicos.
pub fn is_chatter(name: &str, text: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let n = name.to_uppercase();
    if n.contains("SBP") {
        return true;
    }
    const PREFIX: &[&str] = &["GP1_MEAS", "GP2_MEAS", "GP3_MEAS", "GP4_MEAS",
        "PUBLIC_MEAS", "MRS_EAS", "ICD_", "DSP_SLEEP", "LS_EMI", "GP1_EL1C"];
    if PREFIX.iter().any(|p| n.starts_with(p)) {
        return true;
    }
    let sin_args = text.trim().is_empty();
    sin_args && (n.ends_with("_STATUS") || n.ends_with("_INFO") || n.ends_with("_DEBUG")
        || n.contains("_CALC_") || n.ends_with("_PARAM_1")
        || (n.contains("TRACE_") && (n.ends_with("_ENABLED") || n.ends_with("_OPTION")
            || n.ends_with("SUPPORT_INFO"))))
}

/// Parte genérica de [`is_chatter`]: volcados de estado **sin argumentos**
/// (`*_STATUS`, `*_INFO`, `*_DEBUG`, `*_CALC_*`, `*_PARAM_1`,
/// `TRACE_*_ENABLED`…). No llevan ningún dato, así que la vista "Todo" los
/// quita siempre; lo demás que quitaba `is_chatter` (SBP, medidas, sueño)
/// lo deciden ahora los grupos «muy verboso» de [`verbose_group`].
pub fn is_heartbeat(name: &str, text: &str) -> bool {
    if name.is_empty() || !text.trim().is_empty() {
        return false;
    }
    let n = name.to_uppercase();
    n.ends_with("_STATUS") || n.ends_with("_INFO") || n.ends_with("_DEBUG")
        || n.contains("_CALC_") || n.ends_with("_PARAM_1")
        || (n.contains("TRACE_") && (n.ends_with("_ENABLED") || n.ends_with("_OPTION")
            || n.ends_with("SUPPORT_INFO")))
}

// ---------------------------------------------------------------- grupos «muy verboso»
/// Grupos de trazas muy frecuentes que la vista en vivo muestra u oculta con
/// un interruptor cada uno (y `fmd-dump --hide` quita). Por defecto en Vivo
/// sólo se ven las medidas de celda. Se deciden sólo por el nombre de la
/// traza. Medido en una captura en reposo de 20 s (46.723 registros):
/// Config ≈ 53 %, Meas ≈ 22 %, Idle ≈ 19 %, Logger ≈ 3 %.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VerboseGroup {
    /// Consultas de configuración y getters de tablas (perfil SBP del
    /// operador, mapeo EARFCN→banda, capacidades del UE, estado de búsqueda
    /// en segundo plano…): el módem las registra en cada consulta aunque el
    /// valor no cambie. Sólo se ocultan las **repeticiones** (ver
    /// [`RepeatTracker`]): la primera vez y cada cambio de valor se ven.
    Config,
    /// Mantenimiento en reposo: evaluación de reselección, criterios de
    /// selección de celda, paging, sueño/despertar del DSP y coexistencia
    /// con Wi-Fi/BT (IDC).
    Idle,
    /// Medidas de celda (servidora y vecinas, L1, filtrado, eventos de
    /// medida): son relevantes, así que tienen su propio interruptor y es el
    /// único grupo que se ve por defecto.
    Meas,
    /// El propio driver de log del módem: aserciones del secuenciador al
    /// restaurar tras el sueño, lectura del puerto DHL y carga de filtros.
    Logger,
}

impl VerboseGroup {
    pub const ALL: [VerboseGroup; 4] = [VerboseGroup::Config, VerboseGroup::Idle, VerboseGroup::Meas, VerboseGroup::Logger];

    /// ¿Se ve por defecto en Vivo? Sólo las medidas de celda.
    pub fn shown_by_default(self) -> bool {
        self == VerboseGroup::Meas
    }

    /// Clave corta (fichero de configuración, `fmd-dump --hide`).
    pub fn key(self) -> &'static str {
        match self {
            VerboseGroup::Config => "config",
            VerboseGroup::Idle => "idle",
            VerboseGroup::Meas => "meas",
            VerboseGroup::Logger => "logger",
        }
    }

    pub fn from_key(k: &str) -> Option<VerboseGroup> {
        VerboseGroup::ALL.into_iter().find(|g| g.key() == k)
    }
}

/// Configuración que se consulta, no eventos: por nombre exacto o prefijo.
const CONFIG_NAMES: &[&str] = &[
    "MRS_EAS_EARFCN_BAND_MAPPING", "MRS_EAS_TFO_CELL_GET", "ERRC_COMMON_NAS_UE_CAPABILITY_INFO",
    "MRS_LATEST_CAMP_ON_RAT", "INFO_WORLD_MODE", "INFO_HVOLTE_MODE", "INFO_IS_IMS_SUPPORT",
    "INFO_CHECK_MODEM_CAPABILITY",
];
const CONFIG_PREFIX: &[&str] = &["INFO_L4C_", "INFO_POWER_LEVEL_THRESHOLDS", "MRS_TRC_CH_"];
const LOGGER_PREFIX: &[&str] = &["LS_", "DHL_", "ICD_", "WT_ICD", "VGSM_TRACE_ICD"];
const MEAS_PREFIX: &[&str] = &[
    "GP1_MEAS", "GP2_MEAS", "GP3_MEAS", "GP4_MEAS", "PUBLIC_MEAS", "MOB_MRM_", "MEME_",
    "ERRC_EVTH_", "STATE_EL1_MEAS", "WARN_MEAS_", "ENTER_NCELL_", "GP2_STABLITY",
];
const IDLE_PREFIX: &[&str] = &[
    "MOB_", "MRS_", "CSCE_", "CS_", "ERRC_LCEL_", "ERRC_LCOM_", "ERRC_CEL_", "ERRC_SYS_",
    "GP1_EL1C", "GP2_CH_", "DSP_SLEEP", "OSTD", "IDC_", "FUNC_IDC_", "FUNC_RCV_HW_SIGNAL",
    "LURR_", "URR_TID", "STATE_EL1_IRT",
];
/// Sueño/energía en cualquier parte del nombre (los mismos de [`is_noise`]).
const IDLE_WORDS: &[&str] = &["SLEEP", "WAKEUP", "WAKE_UP", "LPM_", "SUSPEND", "SLP_",
    "IDLE_HINT", "DORMANT", "POWER_STATE", "PWR_STATE", "CLK_OFF", "CLOCK_OFF",
    "DEEP_IDLE", "LOW_POWER"];

/// Grupo opcional al que pertenece una traza, o `None` si siempre se ve.
/// Orden: driver de log, configuración por nombre, medidas, getters
/// genéricos (`*_GET_*`) y, por último, reposo. Un evento con nombre propio
/// ([`is_key_event`]: attach, handover, fin de reselección…) nunca cae en
/// reposo.
pub fn verbose_group(name: &str) -> Option<VerboseGroup> {
    if name.is_empty() {
        return None;
    }
    let n = name.to_uppercase();
    let pre = |l: &[&str]| l.iter().any(|p| n.starts_with(p));
    if pre(LOGGER_PREFIX) {
        return Some(VerboseGroup::Logger);
    }
    if n.contains("SBP") || CONFIG_NAMES.contains(&n.as_str()) || pre(CONFIG_PREFIX)
        || (n.starts_with("NRRC_TRACE_")
            && (n.ends_with("_ENABLED") || n.ends_with("_OPTION") || n.ends_with("SUPPORT_INFO")))
    {
        return Some(VerboseGroup::Config);
    }
    if pre(MEAS_PREFIX) {
        return Some(VerboseGroup::Meas);
    }
    if n.contains("_GET_") || n.ends_with("_GET") {
        return Some(VerboseGroup::Config);
    }
    if is_key_event(&n) {
        return None;
    }
    if pre(IDLE_PREFIX) || IDLE_WORDS.iter().any(|w| n.contains(w)) {
        return Some(VerboseGroup::Idle);
    }
    None
}

/// [`verbose_group`] teniendo en cuenta la familia de la traza: lo de la
/// familia LPP (posicionamiento, p. ej. la info de celdas vecinas que se
/// prepara para E-CID) nunca se oculta, se llame como se llame.
pub fn verbose_group_for(name: &str, family: &str) -> Option<VerboseGroup> {
    if family == "LPP" {
        None
    } else {
        verbose_group(name)
    }
}

/// Para el grupo [`VerboseGroup::Config`]: ¿es esta traza una repetición sin
/// cambios? El texto se parte por el último separador (`:` o espacio): lo de
/// delante es la clave consultada (`[SBP1]828`, EARFCN `1501`…) y lo de
/// detrás el valor. Es repetición si esa clave ya salió con el mismo valor;
/// la primera vez y cada cambio (también A→B→A) no lo son.
#[derive(Default)]
pub struct RepeatTracker {
    last: std::collections::HashMap<(String, String), String>,
}

impl RepeatTracker {
    /// Claves distintas que se recuerdan como mucho (getters con argumentos
    /// siempre distintos); al pasarse se empieza de cero.
    const MAX_KEYS: usize = 50_000;

    pub fn is_repeat(&mut self, name: &str, text: &str) -> bool {
        let t = text.trim();
        let (k, v) = match t.rfind(':').or_else(|| t.rfind(char::is_whitespace)) {
            Some(i) => (t[..i].trim(), t[i + 1..].trim()),
            None => ("", t),
        };
        let key = (name.to_string(), k.to_string());
        if self.last.get(&key).is_some_and(|prev| prev == v) {
            return true;
        }
        if self.last.len() >= Self::MAX_KEYS {
            self.last.clear();
        }
        self.last.insert(key, v.to_string());
        false
    }

    /// Olvida lo visto (al empezar otra sesión del logger).
    pub fn clear(&mut self) {
        self.last.clear();
    }
}

/// Volcado hex+ascii en columnas de 16 (para el diálogo de detalle).
pub fn hex_dump(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 4);
    for (i, chunk) in data.chunks(16).enumerate() {
        out.push_str(&format!("{:04x}  ", i * 16));
        for b in chunk {
            out.push_str(&format!("{b:02x} "));
        }
        for _ in chunk.len()..16 {
            out.push_str("   ");
        }
        out.push(' ');
        for b in chunk {
            out.push(if (0x20..0x7f).contains(b) { *b as char } else { '.' });
        }
        out.push('\n');
    }
    out
}

/// Prefijos de máquinas de estado internas: emiten una traza por paso sin
/// argumentos. Se ven en modo "Todo", pero en "Útil" sólo si son un evento
/// con nombre propio (ATTACH, HANDOVER, PDN...).
pub const PLUMBING: &[&str] = &[
    "MOB_", "MRM_", "IMMC_", "CJDG_", "LCEL_", "LCOM_", "LTECSR_", "HICON_",
    "CCTRL_", "EVTH_", "MEAS_", "NCELL_", "PLMNSEL_", "CEL_COMMON_", "CH_",
    "SYS_", "L4C_", "L4BPDN_", "GP1_", "GP2_", "GP3_", "GP4_", "MRS_", "ICD_",
    "DSP_", "LS_", "TR_", "URLC_", "DRLC_", "UMAC_", "ERRC_SYS_", "NRRC_IDLE_",
    "NRRC_MAIN_", "ESM_CMN_", "EMM_TIMER", "EMM_CTRL_", "RSC_", "CONN_", "TAKE_",
];

pub fn is_plumbing(name: &str) -> bool {
    let n = name.to_uppercase();
    PLUMBING.iter().any(|p| n.starts_with(p))
}

/// Eventos que sí interesan para depurar registro, datos, movilidad y LPP.
pub fn is_key_event(name: &str) -> bool {
    let n = name.to_uppercase();
    // Los CRC de SIB/MIB son contadores de checksum, no recepciones.
    if n.contains("CRC") {
        return false;
    }
    const KEYS: &[&str] = &[
        "ATTACH", "REGISTRATION", "TAU_", "AUTH", "SECURITY_MODE", "CIPHER", "INTEGRITY",
        "PDN", "BEARER", "DEFAULT_EPS", "RRC_SETUP", "RRC_RELEASE", "RRC_CONN",
        "RECONFIG", "HANDOVER", "SIB1_RX", "MIB_RX", "CELL_CHANGE", "SERV_CELL",
        "OUT_OF_SERVICE", "CAMP", "RESEL_DONE", "RESEL_END", "PLMN_CHANGE", "DETACH",
    ];
    KEYS.iter().any(|k| n.contains(k))
}

/// Criterio de la vista "Útil" (por defecto): lo que aporta información.
pub fn is_useful(family: &str, sev: Severity, name: &str, text: &str) -> bool {
    if is_noise(name, text) || is_chatter(name, text) {
        return false;
    }
    if family == "LPP" || is_key_event(name) {
        return true;
    }
    if is_plumbing(name) {
        return false;
    }
    sev != Severity::Info
}

fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() <= n { return s.to_string(); }
    s.chars().take(n.saturating_sub(1)).collect::<String>() + "…"
}

/// Línea para la vista en vivo: hora, familia, etiqueta legible, argumentos
/// recortados y, si el registro se repite, el contador `(xN)`.
pub fn markup_line(r: &Rendered, stamp: &str, count: u32, args_chars: usize) -> String {
    let color = family_color(r.family);
    let name = r.name.as_deref().unwrap_or("");
    let text = trunc(&label(name), 48);
    let args = if r.text.trim().is_empty() {
        String::new()
    } else {
        format!(" <span foreground=\"#565f89\">{}</span>", esc(&trunc(r.text.trim(), args_chars)))
    };
    let sev = match r.severity {
        Severity::Error => " foreground=\"#f7768e\" weight=\"bold\"",
        Severity::Warn => " foreground=\"#e0af68\"",
        Severity::Info => "",
    };
    let counter = if count > 1 {
        format!(" <span foreground=\"#7dcfff\" weight=\"bold\">(x{count})</span>")
    } else {
        String::new()
    };
    format!(
        "<span foreground=\"#414868\">{}</span> <span foreground=\"{color}\" weight=\"bold\">{:<4}</span><span{sev}> {text}</span>{args}{counter}",
        esc(stamp), r.family
    )
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn family_color(fam: &str) -> &'static str {
    match fam {
        "EMM" => "#7aa2f7",
        "ESM" => "#7dcfff",
        "NAS" => "#89b4fa",
        "RRC" => "#bb9af7",
        "NRRC" => "#9d7cd8",
        "LPP" => "#e0af68",
        "SIM" => "#9ece6a",
        "IMS" => "#73daca",
        "CS" => "#2ac3de",
        "DATA" => "#ff9e64",
        "L2" => "#c0caf5",
        "PHY" => "#565f89",
        "AT" => "#a9b1d6",
        "STK" => "#c099ff",
        "GNSS" => "#a6e3a1",
        "SYS" => "#6b7089",
        _ => "#565f89",
    }
}

/// Lista de familias para la UI (checkbox de la barra lateral).
pub fn families() -> Vec<&'static str> {
    #[cfg(feature = "tracedb")]
    {
        return tracedb::FAMS[..17].to_vec();
    }
    #[cfg(not(feature = "tracedb"))]
    {
        vec!["EMM", "ESM", "NAS", "RRC", "NRRC", "LPP", "SIM", "CS", "PHY", "AT", "MISC"]
    }
}

/// Línea en Pango markup, con color por familia y rojo para errores.
pub fn markup(r: &Rendered) -> String {
    let (sev_open, sev_close) = match r.severity {
        Severity::Error => ("<span foreground=\"#f7768e\" weight=\"bold\">", "</span>"),
        Severity::Warn => ("<span foreground=\"#e0af68\">", "</span>"),
        Severity::Info => ("", ""),
    };
    let fam = r.family;
    let id = r.id.map(|i| format!("0x{i:08X} ")).unwrap_or_default();
    let name = r.name.as_deref().unwrap_or("");
    let name_mark = if !name.is_empty() && is_relevant(name) {
        format!("<b>{}</b>", esc(name))
    } else {
        esc(name)
    };
    let text = if r.text.is_empty() { String::new() } else { format!("  <span foreground=\"#6b7089\">{}</span>", esc(&r.text)) };
    format!(
        "{sev_open}<span foreground=\"{}\" weight=\"bold\">[{fam:<4}]</span>{sev_close} <span foreground=\"#565f89\">{id}</span>{name_mark}{text}",
        family_color(fam)
    )
}

// ---------------------------------------------------------------- clasificación
pub struct Category {
    pub key: &'static str,
    pub title: &'static str,
    pub words: &'static [&'static str],
    pub screen_default: bool,
    pub file_default: bool,
}

pub const CATEGORIES: &[Category] = &[
    Category { key: "lpp", title: "LPP / localización", screen_default: true, file_default: true,
        words: &["lpp", "lppe", "agnss", "otdoa", "requestlocation", "providelocation", "lcs", "location_request"] },
    Category { key: "auth", title: "Autenticación / seguridad", screen_default: true, file_default: true,
        words: &["auth", "aka", "authentication", "security mode", "securitymode", "integrity", "cipher", "nas_sc"] },
    Category { key: "handover", title: "Handover / movilidad", screen_default: true, file_default: true,
        words: &["handover", "handover_command", "reconfigurationwithsync", "mobilityfromnr", "mobilityfromeutra", "measurement report", "cellchange"] },
    Category { key: "reg", title: "Registro / attach", screen_default: true, file_default: true,
        words: &["attach", "tau", "registration", "pdn", "bearer", "esm", "emm"] },
    Category { key: "rrc", title: "RRC / NAS", screen_default: true, file_default: true,
        words: &["rrc", "nas", "sib", "mib", "rach", "paging", "rrcsetup"] },
    Category { key: "nr", title: "5G NR", screen_default: true, file_default: true,
        words: &["nr_rrc", "nrrc", "nr_nas", "gnb", "ssb", "beam"] },
    Category { key: "phy", title: "PHY / L1", screen_default: true, file_default: true,
        words: &["pdcch", "pdsch", "pusch", "pucch", "cqi", "sinr", "rsrp", "mcs", "phy"] },
    Category { key: "err", title: "Errores / fallos", screen_default: true, file_default: true,
        words: &["fail", "error", "reject", "abort", "timeout", "radio link failure", "rlf", "assert"] },
];

pub fn classify(text: &str) -> Vec<&'static str> {
    if text.is_empty() {
        return Vec::new();
    }
    // "cannot_handover" es un estado de PDN, no un handover
    let low = text.to_lowercase().replace("cannot_handover", "cannot_ho");
    let mut out = Vec::new();
    for c in CATEGORIES {
        for w in c.words {
            if low.contains(w) {
                out.push(c.key);
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn grupos_de_ruido() {
        use VerboseGroup::*;
        let casos: &[(&str, Option<VerboseGroup>)] = &[
            ("INFO_SBP_FEATURE", Some(Config)),
            ("WARNING_L4BSBP_PLMN_ID_NOT_MATCH", Some(Config)),
            ("MRS_EAS_EARFCN_BAND_MAPPING", Some(Config)),
            ("ERRC_COMMON_NAS_UE_CAPABILITY_INFO", Some(Config)),
            ("MRS_GET_BG_SEARCH_STATUS_ALL_IN_TEST_MODE", Some(Config)),
            ("EMM_PLMNSEL_GET_CUR_PLMN", Some(Config)),
            ("INFO_L4C_BOOT_MODE", Some(Config)),
            ("LS_ASSERT", Some(Logger)),
            ("DHL_PORT_READ", Some(Logger)),
            ("ICD_FILTER_SET_START", Some(Logger)),
            ("GP1_MEAS_NCM_ONE_SHOT_RESULT_1", Some(Meas)),
            ("PUBLIC_MEAS_L1_FILTERING_RLT", Some(Meas)),
            ("MOB_MRM_SERV_MEAS_RSLT", Some(Meas)),
            // getter de una medida: es medida, no configuración
            ("MOB_MRM_GET_PCELL_MEAS_SNR_API", Some(Meas)),
            ("ERRC_EVTH_EVT_JDG_RSLT", Some(Meas)),
            ("MOB_COM_RESEL_CALC_SRXLEV", Some(Idle)),
            ("MOB_CJDG_RESEL_CRITERIA_FAIL_LOW_PRIO_S_R", Some(Idle)),
            ("OSTD_LEAVE_SLEEP_TRG", Some(Idle)),
            ("DSP_SLEEP_FLOW_DEACTIVATE", Some(Idle)),
            ("IDC_SCHEDULE_LTE_NR_MSG", Some(Idle)),
            ("ERRC_LCEL_PAGING_HANDLE_PAGING_1", Some(Idle)),
            ("CSCE_SERVING_CELL_INFO_FDD", Some(Idle)),
            // eventos con nombre propio y señalización: siempre se ven
            ("MOB_RESEL_DONE", None),
            ("ERRC_CEL_HANDOVER_START", None),
            ("EMM_ATTACH_REQUEST", None),
            ("LPP_LOC_PRECHECK_COMMON_REQUEST_LOCATION_INFORMATION", None),
            ("EMM_TIMER_EXPIRY", None),
            ("", None),
        ];
        for (n, g) in casos {
            assert_eq!(verbose_group(n), *g, "{n}");
        }
        for g in VerboseGroup::ALL {
            assert_eq!(VerboseGroup::from_key(g.key()), Some(g));
        }
        // la familia LPP manda: nunca se oculta
        assert_eq!(verbose_group_for("ENTER_NCELL_NCELL_INFO_HDLR", "LPP"), None);
        assert_eq!(verbose_group_for("ENTER_NCELL_NCELL_INFO_HDLR", "PHY"), Some(Meas));
    }

    #[test]
    fn repeticiones_de_config() {
        let mut r = RepeatTracker::default();
        // primera vez de cada clave: se ve; repetición: no
        assert!(!r.is_repeat("INFO_SBP_FEATURE", "[SBP1]828:0"));
        assert!(!r.is_repeat("INFO_SBP_FEATURE", "[SBP1]121:0"));
        assert!(r.is_repeat("INFO_SBP_FEATURE", "[SBP1]828:0"));
        // cambio de valor, y vuelta al valor anterior: se ven los dos
        assert!(!r.is_repeat("INFO_SBP_FEATURE", "[SBP1]828:1"));
        assert!(!r.is_repeat("INFO_SBP_FEATURE", "[SBP1]828:0"));
        // getters con argumentos separados por espacios
        assert!(!r.is_repeat("MRS_EAS_EARFCN_BAND_MAPPING", "1501 3"));
        assert!(!r.is_repeat("MRS_EAS_EARFCN_BAND_MAPPING", "9360 28"));
        assert!(r.is_repeat("MRS_EAS_EARFCN_BAND_MAPPING", "1501 3"));
        assert!(!r.is_repeat("MRS_EAS_TFO_CELL_GET", "1501 443 0"));
        assert!(r.is_repeat("MRS_EAS_TFO_CELL_GET", "1501 443 0"));
        // misma clave en otra traza: independiente
        assert!(!r.is_repeat("INFO_SBP_DATA", "[SBP1]828:0"));
        // sin texto
        assert!(!r.is_repeat("ERRC_LCOM_GET_CB_CTRL_INFO", ""));
        assert!(r.is_repeat("ERRC_LCOM_GET_CB_CTRL_INFO", ""));
        r.clear();
        assert!(!r.is_repeat("INFO_SBP_FEATURE", "[SBP1]828:0"));
    }

    #[test]
    fn heartbeat_sin_argumentos() {
        assert!(is_heartbeat("MOB_CJDG_ONE_SEC_TIMER_STATUS", ""));
        assert!(!is_heartbeat("MOB_CJDG_ONE_SEC_TIMER_STATUS", "1"));
        // los que antes quitaba is_chatter por prefijo ya no: van por grupos
        assert!(!is_heartbeat("INFO_SBP_FEATURE", "[SBP1]828:0"));
        assert!(!is_heartbeat("GP1_MEAS_FXP_SCALE", "12 3"));
    }

    use super::*;

    #[test]
    fn snappy_literal() {
        // bloque con un literal de 5 bytes "hello"
        let data = [5u8, 0x10, b'h', b'e', b'l', b'l', b'o'];
        assert_eq!(snappy_decompress(&data).unwrap(), b"hello");
    }

    #[test]
    fn record_id_y_data_estructurada() {
        // payload real: 01 f8 f9 | id 0x14600023 (EMM) | ...
        let mut buf = vec![0x15u8, 13, 0, 0, 0];
        buf.extend_from_slice(&[0x01, 0xf8, 0xf9, 0x23, 0x00, 0x60, 0x14, 0x00, 0x01]);
        let recs = records(&buf);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].id, Some(0x1460_0023));
    }

    #[cfg(feature = "tracedb")]
    #[test]
    fn trace_names() {
        assert_eq!(tracedb::name(0x1460_0023), Some("EMM_INTERNAL_INFO_GROUP3"));
        assert_eq!(tracedb::family(0x1460_0023), "EMM");
        assert_eq!(tracedb::family(0x2E70_0014), "LPP");
        assert_eq!(tracedb::family(0x37A0_0001), "NRRC");
        assert_eq!(tracedb::family(0x13C0_009B), "ESM");
    }

    #[test]
    fn nombres_cortos_y_ruido() {
        for n in ["EMM_INTERNAL_INFO_GROUP3", "NRRC_TRACE_ENDC_ENABLED", "LBS_L4C_MSG_RECEIVED"] {
            let s = short_name(n);
            for p in ["TRACE_", "FUNC_", "INFO_", "STATE_", "EMM_", "NRRC_", "LBS_"] {
                assert!(!s.starts_with(p), "{n} -> {s}");
            }
            assert!(s.chars().count() <= 21, "{n} -> {s}");
        }
        assert!(is_noise("OSTD_LPM_STATUS", ""));
        assert!(is_noise("OSTD_LEAVE_SLEEP_TRG2_MD97", ""));
        assert!(!is_noise("EMM_ATTACH_REQUEST", ""));
        assert!(!is_noise("OSTD_LPM_STATUS", "fail to enter sleep"));
    }

    #[test]
    fn filtros_vista_util() {
        // SBP = config, fuera siempre
        assert!(is_chatter("INFO_SBP_DATA", ""));
        assert!(is_chatter("MRS_EAS_EARFCN_BAND_MAPPING", ""));
        // volcado de estado sin argumentos: fuera; con error, se queda
        assert!(is_chatter("MOB_CJDG_RESEL_PARAM_1", ""));
        assert!(!is_chatter("MOB_HANDOVER_START", "cell=1"));
        assert!(is_useful("LPP", Severity::Info, "LPP_SEND_PEER_MSG", ""));
        assert!(is_useful("EMM", Severity::Info, "EMM_ATTACH_REQUEST", ""));
        assert!(!is_useful("RRC", Severity::Info, "MOB_COM_RESEL_CALC_SRXLEV", ""));
        assert!(!is_useful("SYS", Severity::Info, "ERRC_SYS_CRC_INFO_SIB1", ""));
        // un error de una máquina interna sigue siendo ruido de fontanería
        assert!(!is_useful("RRC", Severity::Error, "MOB_CJDG_RESEL_CRITERIA_FAIL", ""));
    }

    #[test]
    fn linea_con_contador_y_hex() {
        let rec = Record { offset: 7, length: 4, text: String::new(),
                           id: Some(0x1460_0023), payload: vec![0x01, 0xf8, 0x00, 0x41] };
        let r = render(&rec);
        let l = markup_line(&r, "12:00", 3, 20);
        assert!(l.contains("(x3)"), "{l}");
        assert!(l.contains("12:00"));
        assert!(hex_dump(&[0x41, 0x42]).starts_with("0000  41 42"));
    }

    #[test]
    fn classify_lpp() {
        assert!(classify("LPP_LOC_PRECHECK").contains(&"lpp"));
        assert!(classify("emergency_PDN_cannot_handover").contains(&"handover") == false);
    }
}
