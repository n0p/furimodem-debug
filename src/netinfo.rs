//! Estado de la red por AT de sólo consulta (para el log JSON de señal).
//!
//! Parsers puros de las respuestas de `AT+COPS?`, `AT+CEREG?`, `AT+ECELL`
//! (MediaTek: servidora + vecinas), `AT+CESQ` y `AT+ECSQ`, y la muestra que
//! los junta. El transporte (oFono `org.ofono.FuriLabs.AT`) va aparte: aquí
//! no hay E/S, así que todo se prueba con respuestas reales capturadas.
//!
//! Independiente de la red: no hay ninguna PLMN, celda ni operador en el
//! código; sólo se interpreta lo que contesta el módem.

/// Partes de una línea `+XXX: a,b,"c",,d`: quita comillas, respeta comas
/// dentro de comillas y deja los campos vacíos como `""`.
fn fields(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for c in line.chars() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(std::mem::take(&mut cur)),
            '\r' | '\n' => {}
            c => cur.push(c),
        }
    }
    out.push(cur);
    out.into_iter().map(|s| s.trim().to_string()).collect()
}

/// Cuerpos de todas las líneas `+TAG: …` de una respuesta. Acepta el texto
/// tal cual (gio) o escapado como lo imprime busctl (`\"`, `\r\n` literales).
fn bodies(resp: &str, tag: &str) -> Vec<String> {
    let norm = resp.replace("\\\"", "\"").replace("\\r", "\r").replace("\\n", "\n");
    let pat = format!("+{tag}:");
    let mut v = Vec::new();
    let mut rest = norm.as_str();
    while let Some(i) = rest.find(&pat) {
        let after = &rest[i + pat.len()..];
        let end = after.find(['\r', '\n']).unwrap_or(after.len());
        v.push(after[..end].trim().to_string());
        rest = &after[end..];
    }
    v
}

fn num<T: std::str::FromStr>(s: &str) -> Option<T> {
    s.trim().parse().ok()
}

/// Identificador hexadecimal de celda/área; `FFFF…` (o vacío) = desconocido.
fn hex_id(s: &str) -> Option<u64> {
    let t = s.trim().trim_start_matches('0');
    if s.trim().is_empty() || (!t.is_empty() && t.chars().all(|c| c == 'F' || c == 'f')) {
        return None;
    }
    u64::from_str_radix(if t.is_empty() { "0" } else { t }, 16).ok()
}

/// `+COPS: <mode>,<format>,<oper>,<AcT>`
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Cops {
    pub plmn: Option<String>,
    pub act: Option<u8>,
}

pub fn parse_cops(resp: &str) -> Option<Cops> {
    let f = fields(&bodies(resp, "COPS").into_iter().next()?);
    Some(Cops {
        plmn: f.get(2).filter(|s| !s.is_empty()).cloned(),
        act: f.get(3).and_then(|s| num(s)),
    })
}

/// `+CEREG: <n>,<stat>[,<tac>,<ci>,<AcT>…]`
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Cereg {
    pub stat: Option<u8>,
    pub tac: Option<u64>,
    pub eci: Option<u64>,
    pub act: Option<u8>,
}

pub fn parse_cereg(resp: &str) -> Option<Cereg> {
    let f = fields(&bodies(resp, "CEREG").into_iter().next()?);
    Some(Cereg {
        stat: f.get(1).and_then(|s| num(s)),
        tac: f.get(2).and_then(|s| hex_id(s)),
        eci: f.get(3).and_then(|s| hex_id(s)),
        act: f.get(4).and_then(|s| num(s)),
    })
}

/// Una celda de `+ECELL`. Los niveles en dB vienen en 1/4 de dB.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Cell {
    /// La primera de la lista es la servidora.
    pub serving: bool,
    /// Tecnología de la celda (`<AcT>` de 27.007: 7 = LTE).
    pub act: Option<u8>,
    pub eci: Option<u64>,
    pub tac: Option<u64>,
    pub mcc: Option<u16>,
    pub mnc: Option<u16>,
    pub pci: Option<u32>,
    pub earfcn: Option<u32>,
    pub rsrp_dbm: Option<f32>,
    pub rsrq_db: Option<f32>,
    pub ta: Option<i32>,
    /// Campos del fabricante sin documentar (ext1..ext3), tal cual.
    pub ext: [Option<i64>; 3],
}

/// `+ECELL: <num>,` y luego, por celda, `<AcT>` y 14 campos: cid, tac, mcc,
/// mnc, pci, sig1, sig2, sig1_dbm×4, sig2_dbm×4, ta, ext1..ext4 (ext4 =
/// EARFCN). Ojo: el `<AcT>` va delante de **cada** celda, no sólo de la
/// primera (comprobado con la respuesta real; son 15 campos por celda).
const ECELL_STRIDE: usize = 15;

pub fn parse_ecell(resp: &str) -> Option<(Option<u8>, Vec<Cell>)> {
    let f = fields(&bodies(resp, "ECELL").into_iter().next()?);
    let n: usize = num(f.first()?)?;
    let act = f.get(1).and_then(|s| num(s));
    let mut cells = Vec::with_capacity(n);
    for i in 0..n {
        let base = 1 + i * ECELL_STRIDE;
        if base + 1 >= f.len() {
            break;
        }
        let g = |k: usize| f.get(base + 1 + k).map(|s| s.as_str()).unwrap_or("");
        let quarter = |s: &str| num::<i32>(s).map(|v| v as f32 / 4.0);
        cells.push(Cell {
            serving: i == 0,
            act: num(&f[base]),
            eci: hex_id(g(0)),
            tac: hex_id(g(1)),
            mcc: num(g(2)),
            mnc: num(g(3)),
            pci: num(g(4)),
            rsrp_dbm: quarter(g(7)),
            rsrq_db: quarter(g(8)),
            ta: num(g(9)),
            ext: [num(g(10)), num(g(11)), num(g(12))],
            earfcn: num(g(13)),
        });
    }
    Some((act, cells))
}

/// `+CESQ: <rxlev>,<ber>,<rscp>,<ecno>,<rsrq>,<rsrp>[,<ss_rsrq>,<ss_rsrp>,<ss_sinr>]`
/// (3GPP TS 27.007), ya pasado a unidades. Los índices "desconocido" (99/255)
/// quedan en `None`.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Cesq {
    pub lte_rsrp_dbm: Option<f32>,
    pub lte_rsrq_db: Option<f32>,
    pub nr_ss_rsrp_dbm: Option<f32>,
    pub nr_ss_rsrq_db: Option<f32>,
    pub nr_ss_sinr_db: Option<f32>,
}

pub fn parse_cesq(resp: &str) -> Option<Cesq> {
    let f = fields(&bodies(resp, "CESQ").into_iter().next()?);
    let idx = |k: usize, unknown: i32| f.get(k).and_then(|s| num::<i32>(s)).filter(|v| *v != unknown);
    Some(Cesq {
        // RSRP 0..97: dBm ≈ índice − 141; RSRQ 0..34: dB = índice/2 − 20
        lte_rsrp_dbm: idx(5, 255).map(|v| v as f32 - 141.0),
        lte_rsrq_db: idx(4, 255).map(|v| v as f32 / 2.0 - 20.0),
        // NR (TS 38.133): SS-RSRP dBm ≈ índice − 157; SS-RSRQ = índice/2 − 43;
        // SS-SINR = índice/2 − 23
        nr_ss_rsrp_dbm: idx(7, 255).map(|v| v as f32 - 157.0),
        nr_ss_rsrq_db: idx(6, 255).map(|v| v as f32 / 2.0 - 43.0),
        nr_ss_sinr_db: idx(8, 255).map(|v| v as f32 / 2.0 - 23.0),
    })
}

/// `+ECSQ` (MediaTek, varias líneas, formato sin documentar): se guardan los
/// números tal cual, una lista por línea.
pub fn parse_ecsq(resp: &str) -> Vec<Vec<i64>> {
    bodies(resp, "ECSQ")
        .into_iter()
        .map(|b| fields(&b).iter().filter_map(|s| num(s)).collect())
        .collect()
}

/// Una muestra completa del estado de la red.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct NetSample {
    pub cops: Option<Cops>,
    pub cereg: Option<Cereg>,
    pub ecell_act: Option<u8>,
    pub cells: Vec<Cell>,
    pub cesq: Option<Cesq>,
    pub ecsq: Vec<Vec<i64>>,
}

impl NetSample {
    /// Junta las respuestas de las cinco consultas (cualquiera puede faltar).
    pub fn from_responses(cops: &str, cereg: &str, ecell: &str, cesq: &str, ecsq: &str) -> Self {
        let (ecell_act, cells) = parse_ecell(ecell).unwrap_or((None, Vec::new()));
        NetSample {
            cops: parse_cops(cops),
            cereg: parse_cereg(cereg),
            ecell_act,
            cells,
            cesq: parse_cesq(cesq),
            ecsq: parse_ecsq(ecsq),
        }
    }

    /// Objeto JSON (sin la posición ni la hora: las pone quien escribe el log).
    pub fn to_json(&self) -> String {
        let mut j = Json::obj();
        if let Some(c) = &self.cops {
            j.str("plmn", c.plmn.as_deref());
            j.num("act", c.act);
        }
        if let Some(r) = &self.cereg {
            j.num("reg_stat", r.stat);
            j.num("tac", r.tac);
            j.num("eci", r.eci);
            j.num("enb_id", r.eci.map(|e| e >> 8));
            j.num("cell_id", r.eci.map(|e| e & 0xff));
        }
        let cell = |c: &Cell| {
            let mut o = Json::obj();
            o.num("act", c.act);
            o.num("pci", c.pci);
            o.num("earfcn", c.earfcn);
            o.num("rsrp_dbm", c.rsrp_dbm);
            o.num("rsrq_db", c.rsrq_db);
            o.num("eci", c.eci);
            o.num("tac", c.tac);
            o.num("mcc", c.mcc);
            o.num("mnc", c.mnc);
            o.num("ta", c.ta);
            o.raw("ext", &format!("[{}]", c.ext.iter()
                .map(|v| v.map(|x| x.to_string()).unwrap_or_else(|| "null".into()))
                .collect::<Vec<_>>().join(",")));
            o.end()
        };
        if let Some(s) = self.cells.iter().find(|c| c.serving) {
            j.raw("serving", &cell(s));
        }
        j.raw("neighbours", &format!("[{}]", self.cells.iter().filter(|c| !c.serving)
            .map(cell).collect::<Vec<_>>().join(",")));
        if let Some(q) = &self.cesq {
            let mut o = Json::obj();
            o.num("lte_rsrp_dbm", q.lte_rsrp_dbm);
            o.num("lte_rsrq_db", q.lte_rsrq_db);
            o.num("nr_ss_rsrp_dbm", q.nr_ss_rsrp_dbm);
            o.num("nr_ss_rsrq_db", q.nr_ss_rsrq_db);
            o.num("nr_ss_sinr_db", q.nr_ss_sinr_db);
            j.raw("signal", &o.end());
        }
        j.raw("ecsq_raw", &format!("[{}]", self.ecsq.iter()
            .map(|l| format!("[{}]", l.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(",")))
            .collect::<Vec<_>>().join(",")));
        j.end()
    }
}

/// Consultas que forman una muestra, en orden (todas de sólo lectura).
pub const QUERIES: [&str; 5] = ["AT+COPS?", "AT+CEREG?", "AT+ECELL", "AT+CESQ", "AT+ECSQ"];

/// Transporte por oFono (`org.ofono.FuriLabs.AT`, D-Bus de sistema). Sólo con
/// la feature `gui` (usa gio); las llamadas bloquean: desde un hilo aparte.
#[cfg(feature = "gui")]
pub mod ofono {
    use super::{NetSample, QUERIES};
    use gtk::gio;
    use gtk::glib::{self, prelude::*};

    /// Primer módem de oFono que tenga la interfaz AT de FuriLabs.
    pub fn modem(conn: &gio::DBusConnection) -> Result<String, String> {
        let v = conn
            .call_sync(Some("org.ofono"), "/", "org.ofono.Manager", "GetModems", None,
                       Some(glib::VariantTy::new("(a(oa{sv}))").unwrap()),
                       gio::DBusCallFlags::NONE, 5_000, None::<&gio::Cancellable>)
            .map_err(|e| format!("oFono no responde: {}", e.message()))?;
        let lista = v.child_value(0);
        for i in 0..lista.n_children() {
            let m = lista.child_value(i);
            let path = m.child_value(0).str().unwrap_or_default().to_string();
            let props = glib::VariantDict::new(Some(&m.child_value(1)));
            let ifaces: Vec<String> = props.lookup("Interfaces").ok().flatten().unwrap_or_default();
            if ifaces.iter().any(|i| i == "org.ofono.FuriLabs.AT") {
                return Ok(path);
            }
        }
        Err("ningún módem de oFono tiene org.ofono.FuriLabs.AT".into())
    }

    /// Un comando AT; la respuesta tal cual (o el error de D-Bus).
    pub fn at(conn: &gio::DBusConnection, modem: &str, cmd: &str) -> Result<String, String> {
        conn.call_sync(Some("org.ofono"), modem, "org.ofono.FuriLabs.AT", "SendCommand",
                       Some(&(cmd,).to_variant()), Some(glib::VariantTy::new("(s)").unwrap()),
                       gio::DBusCallFlags::NONE, 10_000, None::<&gio::Cancellable>)
            .map(|v| v.child_value(0).str().unwrap_or_default().to_string())
            .map_err(|e| e.message().to_string())
    }

    /// Una muestra completa. Una consulta que falle cuenta como respuesta
    /// vacía; si fallan todas, error.
    pub fn sample(conn: &gio::DBusConnection, modem: &str) -> Result<NetSample, String> {
        let mut r: Vec<String> = Vec::with_capacity(QUERIES.len());
        let mut fallos = Vec::new();
        for q in QUERIES {
            match at(conn, modem, q) {
                Ok(s) => r.push(s),
                Err(e) => {
                    fallos.push(format!("{q}: {e}"));
                    r.push(String::new());
                }
            }
        }
        if fallos.len() == QUERIES.len() {
            return Err(fallos.join("; "));
        }
        Ok(NetSample::from_responses(&r[0], &r[1], &r[2], &r[3], &r[4]))
    }
}

/// Escritor mínimo de objetos JSON (sin dependencias): omite los `None`.
pub struct Json {
    s: String,
    first: bool,
}

impl Json {
    pub fn obj() -> Self {
        Json { s: String::from("{"), first: true }
    }

    fn key(&mut self, k: &str) {
        if !self.first {
            self.s.push(',');
        }
        self.first = false;
        self.s.push('"');
        self.s.push_str(k);
        self.s.push_str("\":");
    }

    pub fn str(&mut self, k: &str, v: Option<&str>) {
        if let Some(v) = v {
            self.key(k);
            self.s.push('"');
            for c in v.chars() {
                match c {
                    '"' => self.s.push_str("\\\""),
                    '\\' => self.s.push_str("\\\\"),
                    c if (c as u32) < 0x20 => self.s.push_str(&format!("\\u{:04x}", c as u32)),
                    c => self.s.push(c),
                }
            }
            self.s.push('"');
        }
    }

    /// Números (enteros o reales); los no finitos se omiten.
    pub fn num<T: Into<JsonNum>>(&mut self, k: &str, v: Option<T>) {
        if let Some(n) = v.map(Into::into) {
            if let Some(txt) = n.0 {
                self.key(k);
                self.s.push_str(&txt);
            }
        }
    }

    /// Valor ya serializado (objeto o lista).
    pub fn raw(&mut self, k: &str, v: &str) {
        self.key(k);
        self.s.push_str(v);
    }

    pub fn end(mut self) -> String {
        self.s.push('}');
        self.s
    }
}

/// Número ya formateado para JSON (`None` si no es finito).
pub struct JsonNum(Option<String>);

macro_rules! json_int {
    ($($t:ty),*) => {$(impl From<$t> for JsonNum { fn from(v: $t) -> Self { JsonNum(Some(v.to_string())) } })*};
}
json_int!(u8, u16, u32, u64, i32, i64, usize);

impl From<f32> for JsonNum {
    fn from(v: f32) -> Self {
        JsonNum(v.is_finite().then(|| format!("{v}")))
    }
}

impl From<f64> for JsonNum {
    fn from(v: f64) -> Self {
        JsonNum(v.is_finite().then(|| format!("{v}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Respuestas reales del teléfono (salida de busctl, con \r\n literales).
    const ECELL: &str = r#"s "\r\n+ECELL: 5,7,\"00F6BF3C9\",\"0D02\",214,1,443,28,12,-452,-56,,7,,1,1501,7,\"00FFFFFFF\",\"FFFF\",,,273,48,19,-372,-42,,15,,,9360,7,\"00FFFFFFF\",\"FFFF\",,,443,46,15,-380,-50,,15,,,6300,7,\"00FFFFFFF\",\"FFFF\",,,214,28,13,-452,-54,,7,,,3724,7,\"00FFFFFFF\",\"FFFF\",,,394,25,8,-464,-64,,6,,,3724\r\nOK\r\n""#;
    const CESQ: &str = r#"s "\r\n+CESQ: 99,99,255,255,12,28,64,41,73\r\nOK\r\n""#;
    const CEREG: &str = r#"s "\r\n+CEREG: 3,1,\"0D02\",\"0F6BF3C9\",13,0,0\r\nOK\r\n""#;
    const COPS: &str = r#"s "\r\n+COPS: 0,2,\"21401\",13\r\nOK\r\n""#;
    const ECSQ: &str = r#"s "\r\n+ECSQ: 12,28,-395,1,1,-55,-450,4096,-8,3\r\n+ECSQ: 64,41,-416,1,1,-45,-461,32768,52,78,32767,32767,32767\r\nOK\r\n""#;

    #[test]
    fn ecell_servidora_y_vecinas() {
        let (act, cells) = parse_ecell(ECELL).unwrap();
        assert_eq!(act, Some(7));
        assert_eq!(cells.len(), 5);
        let s = &cells[0];
        assert!(s.serving);
        assert_eq!(s.eci, Some(0x0F6BF3C9));
        assert_eq!(s.tac, Some(0x0D02));
        assert_eq!((s.mcc, s.mnc), (Some(214), Some(1)));
        assert_eq!((s.pci, s.earfcn), (Some(443), Some(1501)));
        assert_eq!((s.rsrp_dbm, s.rsrq_db), (Some(-113.0), Some(-14.0)));
        let n = &cells[1];
        assert!(!n.serving);
        // las vecinas no traen identidad global: FFFF… = desconocido
        assert_eq!((n.eci, n.tac, n.mcc), (None, None, None));
        assert_eq!((n.pci, n.earfcn), (Some(273), Some(9360)));
        assert_eq!((n.rsrp_dbm, n.rsrq_db), (Some(-93.0), Some(-10.5)));
        assert_eq!(cells[4].earfcn, Some(3724));
    }

    #[test]
    fn cereg_cops_cesq() {
        let r = parse_cereg(CEREG).unwrap();
        assert_eq!((r.stat, r.tac, r.eci, r.act), (Some(1), Some(0x0D02), Some(0x0F6BF3C9), Some(13)));
        let c = parse_cops(COPS).unwrap();
        assert_eq!((c.plmn.as_deref(), c.act), (Some("21401"), Some(13)));
        let q = parse_cesq(CESQ).unwrap();
        assert_eq!(q.lte_rsrp_dbm, Some(-113.0));
        assert_eq!(q.lte_rsrq_db, Some(-14.0));
        assert_eq!(q.nr_ss_rsrp_dbm, Some(-116.0));
        assert_eq!(q.nr_ss_rsrq_db, Some(-11.0));
        assert_eq!(q.nr_ss_sinr_db, Some(13.5));
        // sin NR ni LTE: todo desconocido
        let q = parse_cesq("+CESQ: 99,99,255,255,255,255").unwrap();
        assert_eq!(q, Cesq::default());
        assert_eq!(parse_ecsq(ECSQ).len(), 2);
        assert_eq!(parse_ecsq(ECSQ)[0][..3], [12, 28, -395]);
    }

    #[test]
    fn sin_escapar_como_llega_por_gio() {
        let plano = "\r\n+ECELL: 1,7,\"00F6BF3C9\",\"0D02\",214,1,443,28,12,-452,-56,,7,,1,1501\r\nOK\r\n";
        let (_, cells) = parse_ecell(plano).unwrap();
        assert_eq!((cells[0].eci, cells[0].earfcn), (Some(0x0F6BF3C9), Some(1501)));
    }

    #[test]
    fn respuestas_vacias_o_error() {
        assert_eq!(parse_ecell("ERROR"), None);
        assert_eq!(parse_cereg(""), None);
        let s = NetSample::from_responses("ERROR", "", "", "", "");
        assert_eq!(s.cells.len(), 0);
        assert_eq!(s.to_json(), r#"{"neighbours":[],"ecsq_raw":[]}"#);
    }

    #[test]
    fn muestra_json() {
        let s = NetSample::from_responses(COPS, CEREG, ECELL, CESQ, ECSQ);
        let j = s.to_json();
        assert!(j.starts_with(r#"{"plmn":"21401","act":13,"reg_stat":1,"tac":3330,"eci":258733001,"enb_id":1010675,"cell_id":201,"#), "{j}");
        assert!(j.contains(r#""serving":{"act":7,"pci":443,"earfcn":1501,"rsrp_dbm":-113,"rsrq_db":-14,"eci":258733001"#), "{j}");
        assert!(j.contains(r#"{"act":7,"pci":273,"earfcn":9360,"rsrp_dbm":-93,"rsrq_db":-10.5,"ext":[15,null,null]}"#), "{j}");
        assert!(j.contains(r#""signal":{"lte_rsrp_dbm":-113,"lte_rsrq_db":-14,"nr_ss_rsrp_dbm":-116"#), "{j}");
        assert_eq!(j.matches('{').count(), j.matches('}').count());
    }
}
