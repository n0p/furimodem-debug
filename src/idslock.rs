//! Un solo IDS del módem en marcha por usuario, sea cual sea la app.
//!
//! Contrato con las otras apps que traen un IDS (`lppguard-ids` de lppguard),
//! que hacen exactamente lo mismo:
//!
//! - cerrojo: `$XDG_RUNTIME_DIR/modem-ids.lock` (sin `XDG_RUNTIME_DIR`,
//!   `/tmp/modem-ids-<uid>.lock`), `flock` exclusivo y no bloqueante, que se
//!   tiene mientras dure el proceso;
//! - quien lo coge deja dentro `<nombre> <pid>\n` (aquí `fmd-ids <pid>`);
//! - si ya lo tiene otro: `ya hay un IDS en marcha: <nombre> <pid>` y sale
//!   con [`EXIT_HELD`] (75); el servicio lleva `RestartPreventExitStatus=75`
//!   para que systemd no lo reintente cada 5 s.
//!
//! El fichero no se borra al salir (el cerrojo es del inodo; borrarlo dejaría
//! a otro con un cerrojo sobre un fichero que ya no ve nadie): sólo cuenta
//! si alguien tiene el `flock`. Para saber quién lo tiene sin cogerlo (la
//! GUI), [`holder`] mira `/proc/locks`.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

/// Código de salida cuando ya hay otro IDS (EX_TEMPFAIL).
pub const EXIT_HELD: i32 = 75;
const LOCK_FILE: &str = "modem-ids.lock";

const LOCK_EX: i32 = 2;
const LOCK_NB: i32 = 4;

extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
    fn getuid() -> u32;
}

fn uid() -> u32 {
    // SAFETY: getuid no falla ni toca memoria
    unsafe { getuid() }
}

/// Ruta del cerrojo para este usuario.
pub fn lock_path() -> PathBuf {
    lock_path_for(std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from), uid())
}

fn lock_path_for(runtime: Option<PathBuf>, uid: u32) -> PathBuf {
    match runtime.filter(|d| !d.as_os_str().is_empty()) {
        Some(d) => d.join(LOCK_FILE),
        None => PathBuf::from(format!("/tmp/modem-ids-{uid}.lock")),
    }
}

/// Quién tiene el cerrojo, según lo que dejó dentro.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holder {
    /// `fmd-ids`, `lppguard-ids`…; `?` si el fichero no lo dice.
    pub name: String,
    pub pid: Option<u32>,
}

impl fmt::Display for Holder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.pid {
            Some(p) => write!(f, "{} {p}", self.name),
            None => write!(f, "{} ?", self.name),
        }
    }
}

fn valid_name(n: &str) -> bool {
    (1..=64).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// `<nombre> <pid>` (primera línea). Un nombre con caracteres raros no se
/// repite tal cual.
pub fn parse_holder(s: &str) -> Option<Holder> {
    let mut it = s.lines().next()?.split_whitespace();
    let (name, pid) = (it.next()?, it.next()?);
    if it.next().is_some() || !valid_name(name) {
        return None;
    }
    Some(Holder { name: name.to_string(), pid: Some(pid.parse().ok()?) })
}

/// Resultado de [`acquire`].
#[derive(Debug)]
pub enum Lock {
    /// Es nuestro: hay que guardar el `File` mientras dure el proceso.
    Mine(File),
    /// Lo tiene otro IDS.
    Held(Holder),
}

/// Abre el cerrojo sin seguir enlaces y sólo si es un fichero normal del
/// usuario (en `/tmp` lo podría haber dejado otro).
fn open_lock(path: &Path) -> io::Result<File> {
    let raro = |m: &str| io::Error::other(format!("{}: {m}", path.display()));
    let antes = match fs::symlink_metadata(path) {
        Ok(m) if !m.file_type().is_file() => return Err(raro("no es un fichero normal")),
        Ok(m) => Some(m),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let f = OpenOptions::new().read(true).write(true).create(true).truncate(false)
        .mode(0o644).open(path)?;
    let m = f.metadata()?;
    if !m.file_type().is_file() || m.uid() != uid() {
        return Err(raro("no es un fichero de este usuario"));
    }
    // entre el lstat y el open alguien lo ha cambiado por otra cosa
    if antes.is_some_and(|a| (a.dev(), a.ino()) != (m.dev(), m.ino())) {
        return Err(raro("ha cambiado mientras se abría"));
    }
    Ok(f)
}

/// Coge el cerrojo como `name` (`fmd-ids`) en [`lock_path`].
pub fn acquire(name: &str) -> io::Result<Lock> {
    acquire_at(&lock_path(), name)
}

pub fn acquire_at(path: &Path, name: &str) -> io::Result<Lock> {
    let mut f = open_lock(path)?;
    // SAFETY: fd válido mientras viva `f`
    if unsafe { flock(f.as_raw_fd(), LOCK_EX | LOCK_NB) } != 0 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::WouldBlock {
            return Err(e);
        }
        return Ok(Lock::Held(read_holder(&mut f)));
    }
    // ya es nuestro: ahora sí se puede vaciar
    f.set_len(0)?;
    f.seek(SeekFrom::Start(0))?;
    f.write_all(format!("{name} {}\n", std::process::id()).as_bytes())?;
    f.flush()?;
    Ok(Lock::Mine(f))
}

/// Lo que dice el fichero de quien tiene el cerrojo. Recién cogido puede
/// estar aún vacío: se espera un poco; si no dice nada, el pid sale de
/// `/proc/locks`.
fn read_holder(f: &mut File) -> Holder {
    for _ in 0..10 {
        let mut s = String::new();
        if f.seek(SeekFrom::Start(0)).is_ok() && f.read_to_string(&mut s).is_ok() {
            if let Some(h) = parse_holder(&s) {
                return h;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let pid = f.metadata().ok().and_then(|m| {
        flock_pid(&fs::read_to_string("/proc/locks").ok()?, m.dev(), m.ino())
    });
    Holder { name: "?".into(), pid }
}

/// `st_dev` de glibc → (major, minor) como los imprime el kernel
/// (gnu_dev_major / gnu_dev_minor).
fn dev_parts(dev: u64) -> (u64, u64) {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & 0xffff_f000);
    let minor = (dev & 0xff) | ((dev >> 12) & 0xffff_ff00);
    (major, minor)
}

/// pid del `flock` que hay sobre el inodo (`dev`, `ino`) en el texto de
/// `/proc/locks` (`1: FLOCK  ADVISORY  WRITE 1234 00:23:3195407 0 EOF`;
/// major y minor en hex). Los que esperan (`->`) no cuentan. En btrfs el
/// dispositivo de `stat` (el del subvolumen) no es el que sale aquí: si
/// ninguno coincide entero, vale el único flock con ese inodo.
pub fn flock_pid(locks: &str, dev: u64, ino: u64) -> Option<u32> {
    let (major, minor) = dev_parts(dev);
    let mut solo_inodo = Vec::new();
    for l in locks.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 6 || f[1] != "FLOCK" {
            continue;
        }
        let mut id = f[5].split(':');
        let (Some(ma), Some(mi), Some(i)) = (id.next(), id.next(), id.next()) else { continue };
        if i.parse::<u64>().ok() != Some(ino) {
            continue;
        }
        let Ok(pid) = f[4].parse::<u32>() else { continue };
        if u64::from_str_radix(ma, 16).ok() == Some(major) && u64::from_str_radix(mi, 16).ok() == Some(minor) {
            return Some(pid);
        }
        solo_inodo.push(pid);
    }
    match solo_inodo[..] {
        [pid] => Some(pid),
        _ => None,
    }
}

/// Quién tiene ahora el cerrojo de [`lock_path`], sin intentar cogerlo (si
/// fmd-ids arrancara justo entonces saldría con 75). `None` = nadie.
pub fn holder() -> Option<Holder> {
    holder_at(&lock_path())
}

pub fn holder_at(path: &Path) -> Option<Holder> {
    let mut f = File::open(path).ok()?;
    let m = f.metadata().ok()?;
    let mut s = String::new();
    let dice = f.read_to_string(&mut s).ok().and_then(|_| parse_holder(&s));
    match fs::read_to_string("/proc/locks") {
        Ok(locks) => {
            let pid = flock_pid(&locks, m.dev(), m.ino())?;
            Some(dice.unwrap_or(Holder { name: "?".into(), pid: Some(pid) }))
        }
        // sin /proc/locks: vale lo que dice el fichero si ese pid sigue vivo
        Err(_) => dice.filter(|h| h.pid.is_some_and(|p| Path::new(&format!("/proc/{p}")).exists())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("idslock-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn ruta() {
        assert_eq!(lock_path_for(Some("/run/user/1000".into()), 1000),
                   PathBuf::from("/run/user/1000/modem-ids.lock"));
        assert_eq!(lock_path_for(None, 1000), PathBuf::from("/tmp/modem-ids-1000.lock"));
        assert_eq!(lock_path_for(Some("".into()), 32011), PathBuf::from("/tmp/modem-ids-32011.lock"));
    }

    #[test]
    fn contenido() {
        assert_eq!(parse_holder("lppguard-ids 4242\n"),
                   Some(Holder { name: "lppguard-ids".into(), pid: Some(4242) }));
        assert_eq!(parse_holder("fmd-ids 7").unwrap().to_string(), "fmd-ids 7");
        for malo in ["", "\n", "fmd-ids", "fmd-ids x", "a b c", "rm;-rf 3", "fmd-ids -1"] {
            assert_eq!(parse_holder(malo), None, "{malo:?}");
        }
        assert_eq!(Holder { name: "?".into(), pid: None }.to_string(), "? ?");
    }

    #[test]
    fn proc_locks() {
        let dev = (0x23u64 << 8) | 0x01; // 23:01 en st_dev de glibc (sin bits altos)
        let t = "1: POSIX  ADVISORY  READ 1915 00:23:727 124 124\n\
                 2: FLOCK  ADVISORY  WRITE 190105 23:01:3195407 0 EOF\n\
                 2: -> FLOCK  ADVISORY  WRITE 190200 23:01:3195408 0 EOF\n\
                 3: FLOCK  ADVISORY  WRITE 777 00:23:3195408 0 EOF\n";
        assert_eq!(flock_pid(t, dev, 3195407), Some(190105));
        // un POSIX sobre el mismo inodo no; el que espera (->) tampoco
        assert_eq!(flock_pid(t, 0x23, 727), None);
        assert_eq!(flock_pid(t, 0x23, 3195408), Some(777));
        // otro dispositivo (btrfs): sólo si ese inodo tiene un único flock
        assert_eq!(flock_pid(t, 0x99, 3195407), Some(190105));
        let dos = "1: FLOCK  ADVISORY  WRITE 5 00:30:42 0 EOF\n2: FLOCK  ADVISORY  WRITE 6 00:31:42 0 EOF\n";
        assert_eq!(flock_pid(dos, 0x99, 42), None);
        assert_eq!(flock_pid(dos, 0x31, 42), Some(6));
        assert_eq!(flock_pid(t, dev, 1), None);
        assert_eq!(flock_pid("", dev, 3195407), None);
        // makedev(259, 5) y makedev(0, 0x12345) de glibc
        assert_eq!(dev_parts(0x10305), (259, 5));
        assert_eq!(dev_parts(0x1230_0045), (0, 0x12345));
    }

    #[test]
    fn una_sola_instancia() {
        let d = tmp("una");
        let p = d.join("modem-ids.lock");
        // de otra app que ya no está: se reescribe
        fs::write(&p, "lppguard-ids 1\n").unwrap();
        let Lock::Mine(f) = acquire_at(&p, "fmd-ids").unwrap() else { panic!("tenía que cogerlo") };
        let yo = Holder { name: "fmd-ids".into(), pid: Some(std::process::id()) };
        assert_eq!(fs::read_to_string(&p).unwrap(), format!("fmd-ids {}\n", std::process::id()));
        // flock es por descripción de fichero abierta: otro open del mismo
        // proceso no lo consigue, como otro proceso
        match acquire_at(&p, "lppguard-ids").unwrap() {
            Lock::Held(h) => assert_eq!(h, yo),
            Lock::Mine(_) => panic!("dos cerrojos a la vez"),
        }
        // el que no lo consigue no toca el contenido
        assert_eq!(fs::read_to_string(&p).unwrap(), format!("fmd-ids {}\n", std::process::id()));
        // la GUI lo ve sin cogerlo
        assert_eq!(holder_at(&p), Some(yo.clone()));
        assert_eq!(holder_at(&p), Some(yo), "mirar no lo coge");
        drop(f);
        // suelto: el fichero sigue ahí, pero no lo tiene nadie
        assert!(p.exists());
        assert_eq!(holder_at(&p), None);
        let Lock::Mine(_g) = acquire_at(&p, "lppguard-ids").unwrap() else { panic!("suelto") };
        assert_eq!(holder_at(&p).map(|h| h.name), Some("lppguard-ids".into()));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn sin_fichero_o_enlace() {
        let d = tmp("enlace");
        assert_eq!(holder_at(&d.join("no-hay")), None);
        let victima = d.join("victima");
        fs::write(&victima, "no tocar\n").unwrap();
        let p = d.join("modem-ids.lock");
        std::os::unix::fs::symlink(&victima, &p).unwrap();
        assert!(acquire_at(&p, "fmd-ids").is_err(), "no sigue enlaces");
        assert_eq!(fs::read_to_string(&victima).unwrap(), "no tocar\n");
        let _ = fs::remove_dir_all(&d);
    }
}
