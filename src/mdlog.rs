//! Control del logger del módem (`emdlogger1_new`) desde el host.
//!
//! El logger escucha en el socket abstracto `@com.mediatek.mdlogger.socket1`,
//! que se ve desde fuera del contenedor: no hace falta `mdl_cli2`/`mdl_hold`
//! ni `capture.sh` dentro de Android (no existen en esta imagen). Lo único que
//! sigue necesitando el contenedor es lanzar/matar el proceso, y eso lo pone
//! quien llama a través de la clausura `lxc_sh`.
//!
//! Tras `start,20` el logger graba hasta recibir `stop` (que además cierra el
//! fichero: `.muxz.tmp` → `.muxz`); cerrar el socket no para nada, así que no
//! hace falta ningún proceso que «sujete» la sesión. Graba en
//! `/data/mdlog/...`, que el host ve en `/android/data/mdlog/...`.

use std::fs;
use std::io::{BufWriter, Read, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::{records, render, MuxzReader};

/// Nombre abstracto del socket de control (sin el `\0` inicial).
pub const SOCK: &str = "com.mediatek.mdlogger.socket1";
/// Directorio de logs tal como lo ve el host.
pub const LOG_DIR: &str = "/android/data/mdlog/debuglogger/mdlog1";

/// Orden para arrancar el logger dentro del contenedor. `secs` acota su vida
/// por si nadie lo para.
pub fn launch_cmd(secs: u64) -> String {
    format!(
        "( env -i ANDROID_DATA=/data ANDROID_ROOT=/system \
         LD_LIBRARY_PATH=/data/local/tmp:/vendor/lib64:/system/lib64 \
         PATH=/system/bin:/vendor/bin \
         setsid sh -c 'timeout {secs} /data/local/tmp/emdlogger1_new' </dev/null >/dev/null 2>&1 & )"
    )
}

/// Orden para matar el logger (tras haber mandado `stop`, nunca antes).
pub const KILL_CMD: &str = "kill -TERM $(pidof emdlogger1_new) 2>/dev/null; sleep 2; \
                            kill -9 $(pidof emdlogger1_new) 2>/dev/null";

fn connect() -> std::io::Result<UnixStream> {
    let addr = SocketAddr::from_abstract_name(SOCK.as_bytes())?;
    let s = UnixStream::connect_addr(&addr)?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    Ok(s)
}

/// Manda un comando de texto y devuelve la respuesta (`cmd,...,1` si fue bien).
pub fn cmd(cmd: &str) -> String {
    let mut s = match connect() {
        Ok(s) => s,
        Err(e) => return format!("error: {e}"),
    };
    if let Err(e) = s.write_all(cmd.as_bytes()) {
        return format!("error: {e}");
    }
    let mut buf = [0u8; 4096];
    match s.read(&mut buf) {
        Ok(n) => String::from_utf8_lossy(&buf[..n]).trim().to_string(),
        Err(e) => format!("sin respuesta: {e}"),
    }
}

/// Arranca la grabación (`start,20`). El logger sigue grabando aunque se
/// cierre el socket; se para con [`cmd`]`("stop")`.
pub fn start() -> Result<String, String> {
    let reply = cmd("start,20");
    if reply.ends_with(",1") {
        Ok(reply)
    } else {
        Err(format!("start rechazado: {reply}"))
    }
}

/// ¿Está grabando ahora mismo? (el fichero abierto es un `.muxz.tmp`).
pub fn recording() -> bool {
    newest_log()
        .map(|p| p.to_string_lossy().ends_with(".muxz.tmp"))
        .unwrap_or(false)
}

/// Sesiones `MDLog1_*` de más nueva a más vieja (por mtime del directorio).
pub fn sessions() -> Vec<PathBuf> {
    let mut v: Vec<(std::time::SystemTime, PathBuf)> = fs::read_dir(LOG_DIR)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("MDLog1_"))
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .collect();
    v.sort_by(|a, b| b.0.cmp(&a.0));
    v.into_iter().map(|(_, p)| p).collect()
}

fn dir_bytes(p: &Path) -> u64 {
    fs::read_dir(p).ok().into_iter().flatten().flatten()
        .map(|e| match e.metadata() {
            Ok(m) if m.is_dir() => dir_bytes(&e.path()),
            Ok(m) => m.len(),
            Err(_) => 0,
        })
        .sum()
}

/// Bytes que ocupan los logs del módem (todas las sesiones).
pub fn log_bytes() -> u64 {
    dir_bytes(Path::new(LOG_DIR))
}

/// Borra las sesiones salvo las `keep` más recientes. Los directorios son
/// 0777 y se borran desde el host; si no se puede, por el contenedor.
/// Devuelve (sesiones borradas, bytes liberados).
pub fn prune(keep: usize, lxc_sh: &dyn Fn(&str) -> String) -> (usize, u64) {
    let (mut n, mut bytes) = (0usize, 0u64);
    for p in sessions().into_iter().skip(keep) {
        let sz = dir_bytes(&p);
        if fs::remove_dir_all(&p).is_err() {
            if let Some(name) = p.file_name().and_then(|f| f.to_str()) {
                lxc_sh(&format!("rm -rf /data/mdlog/debuglogger/mdlog1/{name}"));
            }
        }
        if !p.exists() {
            n += 1;
            bytes += sz;
        }
    }
    (n, bytes)
}

/// `1.9 GB`, `120 MB`, `12 KB`.
pub fn human(bytes: u64) -> String {
    let b = bytes as f64;
    if b >= 1e9 { format!("{:.1} GB", b / 1e9) }
    else if b >= 1e6 { format!("{:.0} MB", b / 1e6) }
    else { format!("{:.0} KB", b / 1e3) }
}

/// `.muxz`/`.muxz.tmp` más reciente visto desde el host.
pub fn newest_log() -> Option<PathBuf> {
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    for entry in fs::read_dir(LOG_DIR).ok()?.flatten() {
        for f in fs::read_dir(entry.path()).ok().into_iter().flatten().flatten() {
            let fp = f.path();
            let name = fp.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if !(name.ends_with(".muxz") || name.ends_with(".muxz.tmp")) {
                continue;
            }
            if let Some(t) = f.metadata().ok().and_then(|m| m.modified().ok()) {
                if best.as_ref().map(|(bt, _)| t > *bt).unwrap_or(true) {
                    best = Some((t, fp));
                }
            }
        }
    }
    best.map(|(_, p)| p)
}

/// Resultado de una captura puntual.
pub struct Capture {
    /// Copia del `.muxz` en el host.
    pub muxz: PathBuf,
    /// Volcado decodificado, una traza por línea.
    pub txt: PathBuf,
    pub records: usize,
}

/// Captura `secs` segundos a `out_dir` (p. ej. `~/l2`).
///
/// Si el logger ya está grabando (modo debug) no se toca: al acabar se copia
/// el fichero actual. Si no, se arranca uno temporal con `lxc_sh` y se para
/// al terminar. `prepare` se llama antes de
/// arrancar (instalar binarios, nodos CCCI…) y su texto se añade al error.
pub fn capture(secs: u64, out_dir: &Path, lxc_sh: &dyn Fn(&str) -> String,
               prepare: &dyn Fn() -> String) -> Result<Capture, String> {
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("no se puede crear {}: {e}", out_dir.display()))?;
    let running = !lxc_sh("pidof emdlogger1_new").trim().is_empty();
    let temporal = !running;
    let mut prep = String::new();
    if temporal {
        prep = prepare();
        lxc_sh(&launch_cmd(secs + 60));
        std::thread::sleep(Duration::from_secs(3));
        let sp = cmd("set_storage_path,/data/mdlog");
        if lxc_sh("pidof emdlogger1_new").trim().is_empty() {
            return Err(format!("el logger no arranca ({prep}{sp})"));
        }
    }
    // Si ya está grabando (modo debug) no se toca; si no, se arranca.
    if temporal || !recording() {
        start().map_err(|e| format!("{e} ({prep})"))?;
    }
    std::thread::sleep(Duration::from_secs(secs));
    if temporal {
        let _ = cmd("stop");
        std::thread::sleep(Duration::from_millis(2500));
        lxc_sh(KILL_CMD);
        std::thread::sleep(Duration::from_secs(1));
    }
    let src = newest_log().ok_or_else(|| "no se generó ningún log".to_string())?;
    let stem = src.file_name().and_then(|s| s.to_str()).unwrap_or("captura.muxz")
        .trim_end_matches(".tmp").to_string();
    let muxz = out_dir.join(&stem);
    fs::copy(&src, &muxz).map_err(|e| format!("no se puede copiar {}: {e}", src.display()))?;
    // el original viene 0777 del contenedor
    let _ = fs::set_permissions(&muxz, std::os::unix::fs::PermissionsExt::from_mode(0o644));
    let txt = muxz.with_extension("txt");
    let n = dump_txt(&muxz, &txt).map_err(|e| format!("volcado: {e}"))?;
    Ok(Capture { muxz, txt, records: n })
}

/// Vuelca un `.muxz` decodificado (`familia nombre texto`) a `txt`.
pub fn dump_txt(muxz: &Path, txt: &Path) -> std::io::Result<usize> {
    let mut r = MuxzReader::open(muxz.to_str().unwrap_or(""))
        .ok_or_else(|| std::io::Error::other("no es un .muxz"))?;
    let mut w = BufWriter::new(fs::File::create(txt)?);
    let mut n = 0usize;
    while let Some(block) = r.next_block() {
        for rec in records(&block) {
            if rec.text.is_empty() && rec.id.is_none() {
                continue;
            }
            let rr = render(&rec);
            writeln!(w, "{:<4} {:<40} {}", rr.family, rr.name.as_deref().unwrap_or("-"), rr.text)?;
            n += 1;
        }
    }
    w.flush()?;
    Ok(n)
}
