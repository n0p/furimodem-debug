//! Decodificación de argumentos de las trazas DHL.
//!
//! Layout de la cabecera, tras el magic `01 f8 f9` (`MAX_HEADER_LEN = 8`):
//!
//! ```text
//! u32 msg_index | u8 trace_class | u8 access_level | u16 module_id
//! ```
//!
//! El `msg_index` va **little-endian sin desplazar**. La nota de "bit-packed,
//! IDs a cualquier alineación" aplica a la capa ULSP (sync `97 79`), que es
//! otro stream dentro del mismo `.muxz`; no a estos registros.
//!
//! Los argumentos se decodifican con la lista de tipos de `_size` (`c`/`d`/`h`/
//! `s`, y `0x82..0x9f` = repite el siguiente tipo N veces) y se renderizan con
//! la cadena de formato del BSP cuando existe.

/// Categoría de un argumento, derivada del código de `_size`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Arg {
    Char(u8),
    U16(u16),
    U32(u32),
    Str(String),
}

impl std::fmt::Display for Arg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Arg::Char(c) => write!(f, "{}", c),
            Arg::U16(v) => write!(f, "{}", v),
            Arg::U32(v) => write!(f, "{}", v),
            Arg::Str(s) => write!(f, "{}", s),
        }
    }
}

/// Cabecera ya parseada de un registro de traza.
#[derive(Clone, Copy, Debug)]
pub struct Header {
    pub id: u32,
    pub class: u8,
    pub access: u8,
    pub module: u16,
}

/// Parsea la cabecera de un payload (`payload[0..3] == 01 f8 f9`).
pub fn header(payload: &[u8]) -> Option<Header> {
    if payload.len() < 11 || &payload[..3] != b"\x01\xf8\xf9" {
        return None;
    }
    let id = u32::from_le_bytes([payload[3], payload[4], payload[5], payload[6]]);
    Some(Header {
        id,
        class: payload[7],
        access: payload[8],
        module: u16::from_le_bytes([payload[9], payload[10]]),
    })
}

/// `module_id` desde el msg_index: bits 20..32.
pub fn module_of(id: u32) -> u16 {
    ((id >> 20) & 0xfff) as u16
}

/// Expande una lista de tipos de `_size` en códigos sueltos.
///
/// `0x82..0x9f` repite el tipo siguiente `n - 0x80` veces; el resto son
/// códigos literales (`c`, `d`, `h`, `s`).
pub fn expand_types(spec: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(spec.len());
    let mut i = 0;
    while i < spec.len() {
        let b = spec[i];
        if (0x82..=0x9f).contains(&b) {
            if i + 1 < spec.len() {
                for _ in 0..(b - 0x80) {
                    out.push(spec[i + 1]);
                }
            }
            i += 2;
        } else if matches!(b, b'c' | b'd' | b'h' | b's') {
            out.push(b);
            i += 1;
        } else {
            i += 1;
        }
    }
    out
}

/// Decodifica los argumentos desde `payload[11..]`.
pub fn args(payload: &[u8], spec: &[u8]) -> Vec<Arg> {
    let mut out = Vec::new();
    let mut off = 11;
    for ty in expand_types(spec) {
        match ty {
            b's' => {
                let end = match payload[off..].iter().position(|&b| b == 0) {
                    Some(e) => e,
                    None => break,
                };
                let s = String::from_utf8_lossy(&payload[off..off + end]).into_owned();
                out.push(Arg::Str(s));
                off += end + 1;
            }
            b'c' => {
                if off >= payload.len() {
                    break;
                }
                out.push(Arg::Char(payload[off]));
                off += 1;
            }
            b'h' => {
                if off + 2 > payload.len() {
                    break;
                }
                out.push(Arg::U16(u16::from_le_bytes([payload[off], payload[off + 1]])));
                off += 2;
            }
            b'd' => {
                if off + 4 > payload.len() {
                    break;
                }
                out.push(Arg::U32(u32::from_le_bytes([
                    payload[off], payload[off + 1], payload[off + 2], payload[off + 3],
                ])));
                off += 4;
            }
            _ => break,
        }
    }
    out
}

/// Cuenta los especificadores de formato que consumen un argumento.
fn spec_count(fmt: &str) -> usize {
    let b = fmt.as_bytes();
    let mut n = 0;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 1 < b.len() && b[i + 1] == b'%' {
                i += 2;
                continue;
            }
            // salta flags/ancho/precisión/longitud
            let mut j = i + 1;
            while j < b.len() && matches!(b[j], b'-' | b'+' | b' ' | b'#' | b'0' | b'.' | b'*')
                || (j < b.len() && b[j].is_ascii_digit())
            {
                j += 1;
            }
            for l in [&b"hh"[..], b"ll", b"h", b"l", b"L", b"z", b"j", b"t"] {
                if b[j..].starts_with(l) {
                    j += l.len();
                    break;
                }
            }
            if j < b.len() {
                if b[j] != b'%' {
                    n += 1;
                }
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    n
}

/// Quita el nombre de tipo que acompaña a `%M` (es para el parser, no para
/// el usuario): `%Msbp_md_feature_enum` -> `%M`.
fn strip_m_types(fmt: &str) -> String {
    let b = fmt.as_bytes();
    let mut out = String::with_capacity(fmt.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && b.get(i + 1) == Some(&b'M') {
            out.push_str("%M");
            i += 2;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
        } else {
            out.push(b[i] as char);
            i += 1;
        }
    }
    out
}

/// Renderiza `fmt` con `args`.
///
/// Devuelve `None` si el número de especificadores no coincide **exactamente**
/// con el de argumentos: preferimos mostrar el crudo antes que inventar.
pub fn render_fmt(fmt: &str, args: &[Arg]) -> Option<String> {
    let fmt = strip_m_types(fmt);
    if spec_count(&fmt) != args.len() {
        return None;
    }
    let b = fmt.as_bytes();
    let mut out = String::with_capacity(fmt.len() + 16);
    let mut ai = 0;
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'%' {
            out.push(b[i] as char);
            i += 1;
            continue;
        }
        if i + 1 < b.len() && b[i + 1] == b'%' {
            out.push('%');
            i += 2;
            continue;
        }
        let mut j = i + 1;
        while j < b.len() && (b[j].is_ascii_digit() || matches!(b[j], b'-' | b'+' | b' ' | b'#' | b'0' | b'.')) {
            j += 1;
        }
        for l in [&b"hh"[..], b"ll", b"h", b"l", b"L", b"z", b"j", b"t"] {
            if b[j..].starts_with(l) {
                j += l.len();
                break;
            }
        }
        let conv = if j < b.len() { b[j] } else { break };
        let mut adv = j + 1;
        if conv == b'M' {
            // el nombre del enum va pegado tras %M
            while adv < b.len() && (b[adv].is_ascii_alphanumeric() || b[adv] == b'_') {
                adv += 1;
            }
        }
        let a = args.get(ai)?;
        ai += 1;
        match conv {
            b'd' | b'i' | b'u' => out.push_str(&a.to_string()),
            b'c' => match a {
                Arg::Char(c) => out.push(*c as char),
                _ => return None,
            },
            b'x' => match a {
                Arg::U32(v) => out.push_str(&format!("{:x}", v)),
                Arg::U16(v) => out.push_str(&format!("{:x}", v)),
                Arg::Char(v) => out.push_str(&format!("{:x}", v)),
                _ => return None,
            },
            b'X' => match a {
                Arg::U32(v) => out.push_str(&format!("{:X}", v)),
                Arg::U16(v) => out.push_str(&format!("{:X}", v)),
                Arg::Char(v) => out.push_str(&format!("{:X}", v)),
                _ => return None,
            },
            b'p' => match a {
                Arg::U32(v) => out.push_str(&format!("0x{:x}", v)),
                Arg::U16(v) => out.push_str(&format!("0x{:x}", v)),
                _ => return None,
            },
            b's' | b'S' => out.push_str(&a.to_string()),
            b'b' | b'f' | b'U' => out.push_str(&a.to_string()),
            b'M' => out.push_str(&a.to_string()),
            _ => return None,
        }
        i = adv;
    }
    Some(out)
}

// ---------------------------------------------------------------- tabla
#[cfg(feature = "tracedb")]
pub mod fmt_db {
    static DB: &[u8] = include_bytes!("formats_db.bin");

    fn u32_at(o: usize) -> u32 {
        u32::from_le_bytes([DB[o], DB[o + 1], DB[o + 2], DB[o + 3]])
    }

    fn n() -> usize {
        u32_at(4) as usize
    }

    fn entries_base() -> usize {
        8
    }

    const ENTRY: usize = 20;

    fn blob_base(n: usize) -> usize {
        8 + n * ENTRY
    }

    fn lookup(id: u32) -> Option<usize> {
        let total = n();
        let base = entries_base();
        let (mut lo, mut hi) = (0usize, total);
        while lo < hi {
            let mid = (lo + hi) / 2;
            let e = base + mid * ENTRY;
            let cur = u32_at(e);
            if cur == id {
                return Some(e);
            } else if cur < id {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        None
    }

    fn slice(total: usize, off: usize, len: usize) -> &'static [u8] {
        let b = blob_base(total) + off;
        &DB[b..b + len]
    }

    /// Cadena de formato de una traza (búsqueda binaria por id).
    pub fn format(id: u32) -> Option<&'static str> {
        let total = n();
        let e = lookup(id)?;
        let off = u32_at(e + 4) as usize;
        let len = u32_at(e + 8) as usize;
        if len == 0 {
            return None;
        }
        std::str::from_utf8(slice(total, off, len)).ok()
    }

    /// Lista de tipos de `_size` para una traza (`c`/`d`/`h`/`s`, 0x82..0x9f).
    pub fn type_spec(id: u32) -> Option<&'static [u8]> {
        let total = n();
        let e = lookup(id)?;
        let off = u32_at(e + 12) as usize;
        let len = u32_at(e + 16) as usize;
        if len == 0 {
            return None;
        }
        Some(slice(total, off, len))
    }
}

/// Texto completo de un registro: nombre + argumentos decodificados.
///
/// Si hay cadena de formato en el BSP y los tipos cuadran, sale la línea
/// renderizada; si no, `NOMBRE arg1 arg2 …`; si no hay cabecera válida, `None`
/// y el llamante decide (normalmente cadenas imprimibles).
#[cfg(feature = "tracedb")]
pub fn decode_text(payload: &[u8], name: Option<&str>) -> Option<String> {
    let h = header(payload)?;
    let spec: &[u8] = fmt_db::type_spec(h.id).unwrap_or(b"");
    let a = args(payload, spec);
    let rendered = fmt_db::format(h.id).and_then(|f| render_fmt(f, &a));
    let name = name.unwrap_or("");
    Some(match rendered {
        Some(r) if !name.is_empty() => format!("{name}: {r}"),
        Some(r) => r,
        None if !a.is_empty() => {
            let joined: Vec<String> = a.iter().map(|x| x.to_string()).collect();
            format!("{name} {}", joined.join(" "))
        }
        None => name.to_string(),
    })
}


/// Nombre legible de cada módulo (MOD_ERRC_MOB -> "RRC movilidad").
pub fn friendly_module(m: &str) -> &str {
    match m {
        "LPP" => "Localización (LPP)",
        "EMM" => "Movilidad EPS (EMM)",
        "ESM" => "Sesiones EPS (ESM)",
        "MM" => "Gestión de movilidad",
        "ERRC" | "RRCE_FDD" => "RRC LTE",
        "ERRC_MOB" => "RRC movilidad",
        "ERRC_CEL" => "RRC célula",
        "ERRC_CHM" => "RRC canal",
        "NRRC" => "RRC 5G",
        "MOB" => "Movilidad",
        "SBP" | "L4BSBP" => "SBP (estado básico)",
        "TCPIP" => "TCP/IP",
        "IMSUA" => "IMS (agente)",
        "IMS_STACK" => "Pila IMS",
        "RMC" => "RIL / módem",
        "SST_COMMON" | "SST" => "Señalización común",
        "LUMAC_DEST" => "MAC LTE",
        "L1SP" | "EL1_MPC" | "EL1" => "Capa 1",
        "AS_FDD" | "FDD" => "Stack FDD",
        "GPS" | "AGPS" | "GNSS" | "UAGPS" => "GNSS",
        "SIM" | "FUNC_SIM" => "SIM",
        "CSCE" => "Selección de celda",
        "DHL" | "DHL_READER" => "DHL (logger)",
        "LS" => "Log service",
        "OSTD" => "Sueño / despertar",
        "NVRAM" => "NVRAM",
        "ATCI" => "AT (comandos)",
        "AUD" => "Audio",
        "XCAP" => "XCAP",
        "SM" => "Sesiones",
        "CC" => "Llamada",
        "DATA" => "Datos",
        "MRS" => "MRS",
        "IDC" => "Control interno",
        "DMF" => "DMF",
        "CCCITTY" => "CCCI (módem)",
        _ => "",
    }
}

// ---------------------------------------------------------------- módulos
#[cfg(feature = "tracedb")]
pub mod mod_db {
    static DB: &[u8] = include_bytes!("mods_db.bin");

    fn u32_at(o: usize) -> u32 {
        u32::from_le_bytes([DB[o], DB[o + 1], DB[o + 2], DB[o + 3]])
    }

    /// Nombre del módulo (prefijo tipo ERRC_MOB) de una traza.
    pub fn module(id: u32) -> Option<&'static str> {
        let n = u32_at(4) as usize;
        let base = 8usize;
        let (mut lo, mut hi) = (0usize, n);
        while lo < hi {
            let mid = (lo + hi) / 2;
            let e = base + mid * 12;
            let cur = u32_at(e);
            if cur == id {
                let off = u32_at(e + 4) as usize;
                let len = u32_at(e + 8) as usize;
                let b = base + n * 12 + off;
                return std::str::from_utf8(&DB[b..b + len]).ok();
            } else if cur < id {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        None
    }
}
