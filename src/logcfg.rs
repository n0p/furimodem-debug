//! Accesos para subir los logs (`~/.mtk-debug-log-pass`) y registro de lo que
//! ya se subió (`uploads.tsv`).
//!
//! El fichero de accesos es un INI mínimo (`[sección]`, `clave = valor`, `#`
//! para comentarios) con dos secciones, `[ssh]` y `[s3]`. Si no existe, la app
//! escribe la plantilla con permisos 600: no se reescribe nunca más (así lo
//! que edite a mano el usuario no se pierde), sólo se lee.
//!
//! El índice de subidas es TSV (`ruta<TAB>método<TAB>epoch<TAB>destino<TAB>bytes<TAB>mtime`)
//! en `$XDG_DATA_HOME/furimodem-debug/uploads.tsv`: una línea por subida
//! correcta. Se usa para habilitar el borrado local: un fichero sólo se puede
//! borrar si tiene una subida correcta **posterior** a su mtime (si volvió a
//! crecer o se tocó, cuenta como no subido).
//!
//! Sin dependencias externas (sólo std) para compilar sin red.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

/// Nombre del fichero de accesos en el HOME.
pub const CONF_NAME: &str = ".mtk-debug-log-pass";

/// Plantilla que se escribe si falta el fichero (permisos 600).
pub const TEMPLATE: &str = r#"# Accesos para subir los logs del módem desde fmd-gui (pestaña Log).
# chmod 600: lleva credenciales. Formato INI mínimo: [sección], clave = valor,
# '#' al principio de línea para comentarios. Lo que falte toma el valor por
# defecto (indicado arriba de cada clave).

[ssh]
# host al que se copian los ficheros (el propio teléfono u otro equipo)
host = 192.0.2.10
user = furios
port = 22
# directorio remoto; se crea con mkdir -p antes de copiar
path = /home/furios/furimodem-logs
# clave privada (se expande ~); vacío = ssh-agent / ~/.ssh por defecto
key = ~/.ssh/id_ed25519
# opciones extra para ssh/scp/rsync (se parten por espacios)
options = -o BatchMode=yes -o StrictHostKeyChecking=accept-new

[s3]
# endpoint del servicio; VACÍO = AWS (https://s3.<region>.amazonaws.com).
# Para otro proveedor S3: https://s3.eu-central-003.backblazeb2.com,
# https://s3.wasabisys.com, https://minio.local:9000 ...
endpoint =
# región de la firma SigV4 (AWS: us-east-1, eu-west-1 ...). Si el endpoint
# contesta "AuthorizationHeaderMalformed" con otra región, la app reintenta
# una vez con la que diga el error.
region = us-east-1
bucket = mtk-modem-logs
access_key =
secret_key =
# prefijo (carpeta) dentro del bucket; se le añade <año>/<mes>/
prefix = furimodem
# auto | true (path-style) | false (virtual-host)
path_style = auto
# a partir de este tamaño se sube por trozos (multipart)
multipart_mb = 32
"#;

/// `$HOME` (o `/home/furios` si no está definido).
pub fn home() -> String {
    std::env::var("HOME").unwrap_or_else(|_| "/home/furios".into())
}

fn expand_home(p: &str) -> String {
    if p == "~" {
        return home();
    }
    match p.strip_prefix("~/") {
        Some(rest) => format!("{}/{}", home(), rest),
        None => p.to_string(),
    }
}

/// `~/.mtk-debug-log-pass`
pub fn config_path() -> PathBuf {
    PathBuf::from(home()).join(CONF_NAME)
}

/// Crea el fichero de accesos con la plantilla si no existe (0600).
/// Devuelve la ruta y si lo ha creado.
pub fn ensure_config() -> std::io::Result<(PathBuf, bool)> {
    let p = config_path();
    if p.exists() {
        return Ok((p, false));
    }
    fs::write(&p, TEMPLATE)?;
    set_600(&p)?;
    Ok((p, true))
}

fn set_600(p: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(p, fs::Permissions::from_mode(0o600))
}

/// Aviso si el fichero de accesos lo puede leer alguien más.
pub fn permissions_warning(p: &Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let m = fs::metadata(p).ok()?.permissions().mode() & 0o777;
    (m & 0o077 != 0).then(|| format!("{} tiene permisos {:o} (deberían ser 600)", p.display(), m))
}

/// Atajo de [`Cfg::load`] (lo que usa la GUI).
pub fn load() -> Result<Cfg, String> {
    Cfg::load()
}

/// Configuración leída del fichero de accesos.
#[derive(Debug, Default, Clone)]
pub struct Cfg {
    secs: BTreeMap<String, BTreeMap<String, String>>,
    /// De dónde se leyó (para los mensajes).
    pub path: PathBuf,
}

fn unquote(v: &str) -> String {
    let t = v.trim();
    let t = t.strip_prefix('"').and_then(|x| x.strip_suffix('"')).unwrap_or(t);
    t.trim().to_string()
}

impl Cfg {
    /// Parsea el INI. Las claves se guardan en minúsculas; los valores se
    /// quedan tal cual (sin comillas envolventes) y las líneas `#`/`;` se
    /// ignoran. Clave fuera de sección va a `[general]`.
    pub fn parse(text: &str, path: PathBuf) -> Cfg {
        let mut secs: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        let mut cur = "general".to_string();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                cur = name.trim().to_lowercase();
                secs.entry(cur.clone()).or_default();
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                secs.entry(cur.clone()).or_default()
                    .insert(k.trim().to_lowercase(), unquote(v));
            }
        }
        Cfg { secs, path }
    }

    /// Lee el fichero (creando la plantilla si falta).
    pub fn load() -> Result<Cfg, String> {
        let (p, _) = ensure_config().map_err(|e| format!("no se puede crear {}: {e}", config_path().display()))?;
        let text = fs::read_to_string(&p).map_err(|e| format!("no se puede leer {}: {e}", p.display()))?;
        Ok(Cfg::parse(&text, p))
    }

    pub fn get(&self, sec: &str, key: &str) -> String {
        self.secs.get(sec).and_then(|m| m.get(key)).cloned().unwrap_or_default()
    }

    fn get_or(&self, sec: &str, key: &str, def: &str) -> String {
        let v = self.get(sec, key);
        if v.is_empty() { def.to_string() } else { v }
    }

    // ---- SSH
    pub fn ssh_host(&self) -> String { self.get("ssh", "host") }
    pub fn ssh_user(&self) -> String { self.get_or("ssh", "user", "furios") }
    pub fn ssh_port(&self) -> String { self.get_or("ssh", "port", "22") }
    pub fn ssh_path(&self) -> String { self.get_or("ssh", "path", "/home/furios/furimodem-logs") }
    /// Clave privada ya con `~` expandido (vacío si no hay).
    pub fn ssh_key(&self) -> String { expand_home(&self.get("ssh", "key")) }
    pub fn ssh_options(&self) -> Vec<String> {
        self.get("ssh", "options").split_whitespace().map(String::from).collect()
    }
    /// `usuario@host:ruta/` (destino de rsync/scp).
    pub fn ssh_remote(&self) -> String {
        format!("{}@{}:{}/", self.ssh_user(), self.ssh_host(),
                self.ssh_path().trim_end_matches('/'))
    }

    // ---- S3
    pub fn s3_endpoint(&self) -> String { self.get("s3", "endpoint") }
    pub fn s3_region(&self) -> String { self.get_or("s3", "region", "us-east-1") }
    pub fn s3_bucket(&self) -> String { self.get_or("s3", "bucket", "mtk-modem-logs") }
    pub fn s3_access_key(&self) -> String { self.get("s3", "access_key") }
    pub fn s3_secret_key(&self) -> String { self.get("s3", "secret_key") }
    pub fn s3_prefix(&self) -> String { self.get("s3", "prefix") }
    pub fn s3_path_style(&self) -> String { self.get_or("s3", "path_style", "auto") }
    pub fn s3_multipart_mb(&self) -> u64 {
        self.get("s3", "multipart_mb").parse().unwrap_or(32).clamp(5, 512)
    }
    /// Qué falta para poder subir a S3 (vacío = listo).
    pub fn s3_missing(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        if self.s3_access_key().is_empty() { v.push("access_key"); }
        if self.s3_secret_key().is_empty() { v.push("secret_key"); }
        if self.s3_bucket().is_empty() { v.push("bucket"); }
        v
    }
    /// Qué falta para poder subir por SSH (vacío = listo).
    pub fn ssh_missing(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        if self.ssh_host().is_empty() { v.push("host"); }
        if self.ssh_user().is_empty() { v.push("user"); }
        v
    }
}

/// Argumentos de `ssh`/`scp` comunes (puerto y clave). `scp` usa `-P`.
fn ssh_common(cfg: &Cfg, scp: bool) -> Vec<String> {
    let mut v = Vec::new();
    let port = cfg.ssh_port();
    if port != "22" && !port.is_empty() {
        v.push(if scp { "-P" } else { "-p" }.to_string());
        v.push(port);
    }
    let key = cfg.ssh_key();
    if !key.is_empty() {
        v.push("-i".into());
        v.push(key);
    }
    v.extend(cfg.ssh_options());
    v
}

/// Crea el directorio remoto (`ssh ... mkdir -p`) para que rsync/scp no
/// fallen con "No such file or directory".
pub fn ssh_mkdir(cfg: &Cfg) -> Result<(), String> {
    let mut c = Command::new("ssh");
    c.args(ssh_common(cfg, false));
    c.arg(format!("{}@{}", cfg.ssh_user(), cfg.ssh_host()));
    c.arg(format!("mkdir -p '{}'", cfg.ssh_path().replace('\'', r"'\''")));
    match c.output() {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(first_err(&o.stderr, "ssh mkdir")),
        Err(e) => Err(format!("no se puede ejecutar ssh: {e}")),
    }
}

fn first_err(stderr: &[u8], ctx: &str) -> String {
    let s = String::from_utf8_lossy(stderr);
    let line = s.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim();
    if line.is_empty() { format!("{ctx}: falló sin mensaje") } else { format!("{ctx}: {line}") }
}

/// Comando (programa + argumentos) de la subida por SSH. `rsync` primero
/// (reanuda y no recopia), `scp` como alternativa si no está o falla.
pub fn ssh_upload_cmds(cfg: &Cfg, file: &Path) -> (Vec<String>, Vec<String>) {
    let local = file.to_string_lossy().to_string();
    let remote = cfg.ssh_remote();
    let mut rsync = vec!["rsync".to_string(), "-a".into(), "--partial".into(),
                         "--human-readable".into(), "--info=progress2".into()];
    let mut e = vec!["ssh".to_string()];
    e.extend(ssh_common(cfg, false));
    rsync.push("-e".into());
    rsync.push(e.join(" "));
    rsync.push(local.clone());
    rsync.push(remote.clone());
    let mut scp = vec!["scp".to_string()];
    scp.extend(ssh_common(cfg, true));
    scp.push(local);
    scp.push(remote);
    (rsync, scp)
}

/// Sube `file` por SSH. `on_line` recibe la salida (para el progreso).
/// Devuelve una descripción del destino si fue bien.
pub fn ssh_upload(cfg: &Cfg, file: &Path,
                  on_line: &mut dyn FnMut(&str)) -> Result<String, String> {
    if !file.exists() {
        return Err(format!("no existe {}", file.display()));
    }
    let miss = cfg.ssh_missing();
    if !miss.is_empty() {
        return Err(format!("falta {} en {} ([ssh])", miss.join(", "), cfg.path.display()));
    }
    let mkdir = ssh_mkdir(cfg);
    let (rsync, scp) = ssh_upload_cmds(cfg, file);
    let mut errs: Vec<String> = Vec::new();
    if let Some(m) = mkdir.err() {
        // no es fatal: puede existir ya o no hacer falta (scp a un dir que
        // existe), pero se informa si luego falla la copia
        errs.push(m);
    }
    for argv in [&rsync, &scp] {
        match run_streaming(argv, on_line) {
            Ok(()) => {
                let size = fs::metadata(file).map(|m| m.len()).unwrap_or(0);
                return Ok(format!("{} → {} ({} B)", argv[0], cfg.ssh_remote(), size));
            }
            Err(e) => errs.push(format!("{}: {}", argv[0], e)),
        }
    }
    Err(errs.join(" · "))
}

/// Ejecuta y va pasando stdout+stderr línea a línea a `on_line`.
fn run_streaming(argv: &[String], on_line: &mut dyn FnMut(&str)) -> Result<(), String> {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    let mut c = Command::new(&argv[0]);
    c.args(&argv[1..]);
    c.stdout(Stdio::piped()).stderr(Stdio::piped()).stdin(Stdio::null());
    let mut child = c.spawn().map_err(|e| format!("no se puede ejecutar {}: {e}", argv[0]))?;
    let err = child.stderr.take();
    let out = child.stdout.take();
    // stderr en un hilo (rsync escribe el progreso ahí y el pipe se llenaría)
    let errs = std::thread::spawn(move || {
        let mut v: Vec<String> = Vec::new();
        if let Some(s) = err {
            for line in BufReader::new(s).lines().map_while(Result::ok) {
                v.push(line);
            }
        }
        v
    });
    if let Some(s) = out {
        for line in BufReader::new(s).lines().map_while(Result::ok) {
            on_line(&line);
        }
    }
    let st = child.wait().map_err(|e| format!("esperando a {}: {e}", argv[0]))?;
    let mut last_err = String::new();
    for l in errs.join().unwrap_or_default() {
        on_line(&l);
        if !l.trim().is_empty() {
            last_err = l;
        }
    }
    if st.success() {
        Ok(())
    } else {
        Err(if last_err.is_empty() {
            format!("salió con {st}")
        } else {
            last_err
        })
    }
}

/// Porcentaje de una línea de progreso (`rsync --info=progress2`:
/// `  1.23M  45%  1.2MB/s`, o `progress 45` del ayudante de S3).
pub fn parse_percent(line: &str) -> Option<f32> {
    // forma del ayudante de S3: `progress 42`
    if let Some(rest) = line.trim().strip_prefix("progress ") {
        return rest.trim().parse::<f32>().ok()
            .filter(|v| (0.0..=100.0).contains(v)).map(|v| v / 100.0);
    }
    let bytes: Vec<char> = line.chars().collect();
    for (i, c) in bytes.iter().enumerate() {
        if *c != '%' { continue; }
        let mut j = i;
        while j > 0 && bytes[j - 1].is_ascii_digit() { j -= 1; }
        if j == i { continue; }
        let n: String = bytes[j..i].iter().collect();
        if let Ok(v) = n.parse::<f32>() {
            if (0.0..=100.0).contains(&v) {
                return Some(v / 100.0);
            }
        }
    }
    None
}

// ---------------------------------------------------------------- índice de subidas

/// Una subida correcta registrada.
#[derive(Debug, Clone, PartialEq)]
pub struct Upload {
    pub path: String,
    /// `ssh` o `s3`.
    pub method: String,
    /// Segundo Unix en que terminó bien.
    pub epoch: u64,
    /// Destino (`usuario@host:ruta` o `bucket/clave`).
    pub dest: String,
    pub bytes: u64,
    /// mtime del fichero en el momento de subirlo.
    pub mtime: u64,
}

fn data_home() -> String {
    std::env::var("XDG_DATA_HOME").unwrap_or_else(|_| format!("{}/.local/share", home()))
}

/// `$XDG_DATA_HOME/furimodem-debug/uploads.tsv`
pub fn index_path() -> PathBuf {
    PathBuf::from(data_home()).join("furimodem-debug").join("uploads.tsv")
}

fn esc(s: &str) -> String {
    s.replace('\\', r"\\").replace('\t', r"\t").replace('\n', r"\n")
}

fn unesc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some(o) => out.push(o),
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

impl Upload {
    pub fn line(&self) -> String {
        format!("{}\t{}\t{}\t{}\t{}\t{}", esc(&self.path), esc(&self.method), self.epoch,
                esc(&self.dest), self.bytes, self.mtime)
    }

    pub fn from_line(l: &str) -> Option<Upload> {
        let f: Vec<&str> = l.split('\t').collect();
        if f.len() < 6 { return None; }
        Some(Upload {
            path: unesc(f[0]),
            method: unesc(f[1]),
            epoch: f[2].parse().ok()?,
            dest: unesc(f[3]),
            bytes: f[4].parse().unwrap_or(0),
            mtime: f[5].parse().unwrap_or(0),
        })
    }
}

/// Lee el índice (una línea por subida; la más reciente al final).
pub fn index_load() -> Vec<Upload> {
    fs::read_to_string(index_path()).ok()
        .map(|t| t.lines().filter_map(Upload::from_line).collect())
        .unwrap_or_default()
}

/// Añade una subida correcta (crea el directorio y deja el fichero en 600).
pub fn index_record(u: &Upload) -> Result<(), String> {
    use std::io::Write as _;
    let p = index_path();
    if let Some(d) = p.parent() {
        fs::create_dir_all(d).map_err(|e| format!("no se puede crear {}: {e}", d.display()))?;
    }
    let mut f = fs::OpenOptions::new().create(true).append(true).open(&p)
        .map_err(|e| format!("no se puede abrir {}: {e}", p.display()))?;
    writeln!(f, "{}", u.line()).map_err(|e| format!("no se puede escribir {}: {e}", p.display()))?;
    let _ = set_600(&p);
    Ok(())
}

/// Borra del índice las entradas de `path` (al borrar el fichero).
pub fn index_forget(path: &str) {
    let keep: Vec<Upload> = index_load().into_iter().filter(|u| u.path != path).collect();
    let p = index_path();
    if let Some(d) = p.parent() {
        let _ = fs::create_dir_all(d);
    }
    let text: String = keep.iter().map(|u| format!("{}\n", u.line())).collect();
    let _ = fs::write(&p, text);
    let _ = set_600(&p);
}

/// Subida correcta de `path` con la que se puede borrar: la más reciente, y
/// sólo si es posterior al mtime actual del fichero (si se tocó después, no
/// vale). Devuelve la entrada.
pub fn uploaded<'a>(list: &'a [Upload], path: &str, mtime_now: u64) -> Option<&'a Upload> {
    list.iter()
        .filter(|u| u.path == path && u.epoch >= mtime_now)
        .max_by_key(|u| u.epoch)
}

/// ¿Se subió por este método en concreto?
pub fn uploaded_by<'a>(list: &'a [Upload], path: &str, method: &str, mtime_now: u64) -> Option<&'a Upload> {
    list.iter()
        .filter(|u| u.path == path && u.method == method && u.epoch >= mtime_now)
        .max_by_key(|u| u.epoch)
}

/// `1.2 MB`, `830 KB`, `12 B` (base decimal, como `mdlog::human`).
pub fn human(bytes: u64) -> String {
    let b = bytes as f64;
    if b >= 1e9 { format!("{:.1} GB", b / 1e9) }
    else if b >= 1e6 { format!("{:.1} MB", b / 1e6) }
    else if b >= 1e3 { format!("{:.0} KB", b / 1e3) }
    else { format!("{bytes} B") }
}

pub fn now_epoch() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn mtime_epoch(m: &fs::Metadata) -> u64 {
    m.modified().ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Fecha local legible `2026-10-26 12:31` a partir del epoch.
/// (Sin crate de fechas: cuenta civil desde 1970, sin zonas horarias.)
pub fn stamp(epoch: u64) -> String {
    let secs = epoch as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}", rem / 3600, (rem % 3600) / 60)
}

/// Algoritmo de Howard Hinnant: días desde 1970 → (año, mes, día).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Fecha `AAAAMM/` para el prefijo de S3 (organización por mes).
pub fn s3_month_dir(epoch: u64) -> String {
    let (y, m, _) = civil_from_days((epoch as i64).div_euclid(86_400));
    format!("{y:04}/{m:02}")
}

/// Dónde puede estar el ayudante `s3put.py`, en orden. `$FMD_S3_HELPER`
/// primero (pruebas y desarrollo).
pub fn helper_candidates() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = Vec::new();
    if let Ok(p) = std::env::var("FMD_S3_HELPER") {
        v.push(PathBuf::from(p));
    }
    v.push(PathBuf::from("/usr/libexec/furimodem-debug/s3put.py"));
    v.push(PathBuf::from("/usr/share/furimodem-debug/s3put.py"));
    v.push(PathBuf::from(format!("{}/furimodem-debug/tools/s3put.py", home())));
    if let Ok(exe) = std::env::current_exe() {
        let dir = exe.parent().map(|p| p.to_path_buf()).unwrap_or_default();
        v.push(dir.join("s3put.py"));
        v.push(dir.join("../libexec/furimodem-debug/s3put.py"));
        v.push(dir.join("../../share/furimodem-debug/s3put.py"));
    }
    v
}

/// Primer candidato que existe.
pub fn helper() -> Option<PathBuf> {
    helper_candidates().into_iter().find(|p| p.exists())
}

#[cfg(test)]
mod tests {
    use super::*;

    const EJEMPLO: &str = "\
# comentario
[ssh]
host = 192.0.2.10
user=furios
port = 2222
path = /home/furios/furimodem-logs/
key = ~/.ssh/id_ed25519
options = -o BatchMode=yes

[s3]
endpoint =
region = eu-west-1
bucket = mtk-modem-logs
access_key = AKIA
secret_key = \"secreta\"
prefix = furimodem
path_style = auto
multipart_mb = 99
";

    #[test]
    fn parsea_ini() {
        let c = Cfg::parse(EJEMPLO, PathBuf::from("/tmp/x"));
        assert_eq!(c.ssh_host(), "192.0.2.10");
        assert_eq!(c.ssh_user(), "furios");
        assert_eq!(c.ssh_port(), "2222");
        assert_eq!(c.ssh_remote(), "furios@192.0.2.10:/home/furios/furimodem-logs/");
        assert_eq!(c.s3_region(), "eu-west-1");
        assert_eq!(c.s3_secret_key(), "secreta", "comillas fuera");
        assert_eq!(c.s3_multipart_mb(), 99);
        assert!(c.ssh_missing().is_empty());
        assert!(c.s3_missing().is_empty());
        assert_eq!(c.get("s3", "endpoint"), "");
    }

    #[test]
    fn valores_por_defecto() {
        let c = Cfg::parse("[ssh]\nhost = h\n", PathBuf::from("/tmp/x"));
        assert_eq!(c.ssh_port(), "22");
        assert_eq!(c.s3_region(), "us-east-1");
        assert_eq!(c.s3_bucket(), "mtk-modem-logs");
        assert_eq!(c.s3_path_style(), "auto");
        assert_eq!(c.s3_multipart_mb(), 32);
        assert_eq!(c.s3_missing(), vec!["access_key", "secret_key"]);
        assert_eq!(c.ssh_missing(), Vec::<&str>::new());
        let vacia = Cfg::parse("", PathBuf::from("/tmp/x"));
        assert_eq!(vacia.ssh_missing(), vec!["host"]);
    }

    #[test]
    fn plantilla_es_valida() {
        let c = Cfg::parse(TEMPLATE, PathBuf::from("/tmp/x"));
        assert_eq!(c.ssh_host(), "192.0.2.10");
        assert_eq!(c.s3_bucket(), "mtk-modem-logs");
        assert_eq!(c.s3_missing(), vec!["access_key", "secret_key"],
                   "la plantilla no lleva credenciales");
    }

    #[test]
    fn expansion_de_home() {
        std::env::set_var("HOME", "/home/prueba");
        assert_eq!(expand_home("~/.ssh/id_ed25519"), "/home/prueba/.ssh/id_ed25519");
        assert_eq!(expand_home("/etc/ssh/x"), "/etc/ssh/x");
        assert_eq!(config_path(), PathBuf::from("/home/prueba/.mtk-debug-log-pass"));
    }

    #[test]
    fn comandos_ssh() {
        let c = Cfg::parse(EJEMPLO, PathBuf::from("/tmp/x"));
        let (rsync, scp) = ssh_upload_cmds(&c, Path::new("/android/data/mdlog/a.muxz"));
        assert_eq!(rsync[0], "rsync");
        assert!(rsync.contains(&"--partial".to_string()));
        let e = rsync.iter().position(|a| a == "-e").unwrap();
        assert!(rsync[e + 1].starts_with("ssh -p 2222 -i "));
        assert_eq!(rsync.last().unwrap(), "furios@192.0.2.10:/home/furios/furimodem-logs/");
        assert_eq!(scp[0], "scp");
        assert!(scp.contains(&"-P".to_string()), "scp usa -P");
        assert!(scp.contains(&"2222".to_string()));
    }

    #[test]
    fn porcentajes() {
        assert_eq!(parse_percent("  1.23M  45%  1.2MB/s  0:00:03"), Some(0.45));
        assert_eq!(parse_percent("progress 100"), Some(1.0));
        assert_eq!(parse_percent("progress 0"), Some(0.0));
        assert_eq!(parse_percent("sin nada"), None);
        assert_eq!(parse_percent("120%"), None);
    }

    #[test]
    fn indice_ida_y_vuelta() {
        let u = Upload {
            path: "/android/data/mdlog/x/MDLog1_2026.muxz".into(),
            method: "s3".into(),
            epoch: 1_790_000_000,
            dest: "mtk-modem-logs/furimodem/2026/10/MDLog1_2026.muxz".into(),
            bytes: 1234,
            mtime: 1_789_999_000,
        };
        let l = u.line();
        assert_eq!(l.split('\t').count(), 6);
        assert_eq!(Upload::from_line(&l), Some(u.clone()));
        assert_eq!(Upload::from_line("basura"), None);
        // el índice dice que se subió antes de tocarlo: no vale para borrar
        let list = vec![u.clone()];
        assert!(uploaded(&list, &u.path, u.mtime).is_some());
        assert!(uploaded(&list, &u.path, u.epoch + 1).is_none());
        assert!(uploaded_by(&list, &u.path, "ssh", u.mtime).is_none());
        assert!(uploaded_by(&list, &u.path, "s3", u.mtime).is_some());
        // escapes
        let raro = Upload { path: "/tmp/a\tb\nc".into(), ..u.clone() };
        assert_eq!(Upload::from_line(&raro.line()), Some(raro));
    }

    #[test]
    fn fechas() {
        assert_eq!(stamp(0), "1970-01-01 00:00");
        assert_eq!(stamp(1_790_000_000), "2026-09-21 14:13");
        assert_eq!(s3_month_dir(1_790_000_000), "2026/09");
        assert_eq!(stamp(1_767_225_600), "2026-01-01 00:00");
    }

    #[test]
    fn tamanos() {
        assert_eq!(human(999), "999 B");
        assert_eq!(human(1500), "2 KB");
        assert_eq!(human(1_500_000), "1.5 MB");
        assert_eq!(human(2_000_000_000), "2.0 GB");
    }

    #[test]
    fn ayudante() {
        let c = helper_candidates();
        assert!(!c.is_empty());
        assert!(c.iter().all(|p| p.to_string_lossy().ends_with("s3put.py")));
        assert!(c.iter().any(|p| p.starts_with("/usr/libexec/furimodem-debug")));
    }
}
