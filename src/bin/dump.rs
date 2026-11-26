//! fmd-dump - volcador de logs L2 del módem (captura + troceado + filtros).

use std::fs::File;
use std::io::{BufWriter, Write};
use std::process::Command;

use furimodem::mdlog;
use furimodem::{classify, verbose_group_for, records, render, MuxzReader, VerboseGroup, RepeatTracker};

const LXC: [&str; 5] = ["sudo", "lxc-attach", "-n", "android", "--"];

fn sh(cmd: &str) -> String {
    let out = Command::new(LXC[0]).args(&LXC[1..]).args(["sh", "-c", cmd]).output();
    match out {
        Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
        Err(e) => format!("error: {e}"),
    }
}

fn cmd_status() {
    let pid = sh("pidof emdlogger1_new").trim().to_string();
    println!("logger pid: {}", if pid.is_empty() { "-" } else { &pid });
    match mdlog::newest_log() {
        Some(p) => {
            let md = std::fs::metadata(&p).ok();
            println!("último log: {} ({} bytes)", p.display(), md.map(|m| m.len()).unwrap_or(0));
        }
        None => println!("sin logs en {}", mdlog::LOG_DIR),
    }
}

/// `--hide config,idle,meas,logger`: los mismos grupos que los interruptores
/// «Muy verboso» de Vivo (aquí, sin `--hide`, se vuelca todo). De `config` sólo se quitan las
/// repeticiones sin cambio de valor. Necesita la base de trazas (build con
/// `--features tracedb` o `gui`); sin ella no hay nombres y no quita nada.
fn cmd_dump(path: &str, out: Option<&str>, cats: Option<&Vec<String>>,
            hide: &[VerboseGroup]) -> std::io::Result<()> {
    let mut r = match MuxzReader::open(path) {
        Some(r) => r,
        None => {
            eprintln!("no se puede abrir {path}");
            return Ok(());
        }
    };
    let mut w: Box<dyn Write> = match out {
        Some(p) => Box::new(BufWriter::new(File::create(p)?)),
        None => Box::new(BufWriter::new(std::io::stdout())),
    };
    let mut n = 0usize;
    let mut kept = 0usize;
    let mut base = 0usize;
    let mut rep = RepeatTracker::default();
    while let Some(block) = r.next_block() {
        for rec in records(&block) {
            n += 1;
            let rc = classify(&rec.text);
            let mut ok = match cats {
                Some(c) => rc.iter().any(|k| c.iter().any(|x| x == k)),
                None => true,
            };
            if ok && !hide.is_empty() {
                let rr = render(&rec);
                let name = rr.name.unwrap_or_default();
                if let Some(g) = verbose_group_for(&name, rr.family) {
                    if hide.contains(&g) {
                        ok = g == VerboseGroup::Config && !rep.is_repeat(&name, &rr.text);
                    }
                }
            }
            if ok {
                let cat = if rc.is_empty() { "-".to_string() } else { rc.join("/") };
                writeln!(w, "{:08x} [{}] len={:5} {}", base + rec.offset, cat, rec.length, rec.text)?;
                kept += 1;
            }
        }
        base += block.len();
    }
    w.flush()?;
    eprintln!("# registros={} volcados={}", n, kept);
    Ok(())
}

fn cmd_capture(secs: u32) -> std::io::Result<()> {
    println!("capturando {}s ...", secs);
    let home = std::env::var("HOME").unwrap_or_else(|_| "/home/furios".into());
    let out_dir = std::path::PathBuf::from(home).join("l2");
    match mdlog::capture(secs as u64, &out_dir, &sh, &|| String::new()) {
        Ok(c) => {
            println!("{}", c.muxz.display());
            println!("{} ({} trazas)", c.txt.display(), c.records);
        }
        Err(e) => eprintln!("captura FALLO: {e}"),
    }
    Ok(())
}

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("uso: fmd-dump dump <muxz> [--out f] [--cats a,b] [--hide config,idle,meas,logger] | status | capture [--secs N]");
        return Ok(());
    }
    match args[1].as_str() {
        "status" => cmd_status(),
        "capture" => {
            let secs = args.iter().position(|a| a == "--secs")
                .and_then(|i| args.get(i + 1))
                .and_then(|v| v.parse().ok())
                .unwrap_or(30);
            cmd_capture(secs)?;
        }
        "dump" => {
            let mut file = String::new();
            let mut out: Option<String> = None;
            let mut cats: Option<Vec<String>> = None;
            let mut hide: Vec<VerboseGroup> = Vec::new();
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--out" => { out = args.get(i + 1).cloned(); i += 2; }
                    "--cats" => {
                        cats = args.get(i + 1).map(|s| s.split(',').map(|x| x.to_string()).collect());
                        i += 2;
                    }
                    "--hide" => {
                        for k in args.get(i + 1).map(|s| s.as_str()).unwrap_or("").split(',') {
                            match VerboseGroup::from_key(k.trim()) {
                                Some(g) => hide.push(g),
                                None => {
                                    eprintln!("--hide: grupo desconocido «{k}» (config, idle, meas, logger)");
                                    std::process::exit(2);
                                }
                            }
                        }
                        i += 2;
                    }
                    v => { file = v.to_string(); i += 1; }
                }
            }
            cmd_dump(&file, out.as_deref(), cats.as_ref(), &hide)?;
        }
        _ => eprintln!("comando desconocido"),
    }
    Ok(())
}
