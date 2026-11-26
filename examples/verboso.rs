//! Cuánto pesa cada grupo «muy verboso» en una captura (`.muxz`), con el
//! mismo criterio que la vista "Todo" de Vivo: `cargo run --release
//! --features gui --example verboso -- <muxz>`.
use furimodem::{is_heartbeat, verbose_group_for, records, render, MuxzReader, VerboseGroup, RepeatTracker};
use std::collections::HashMap;

fn main() {
    let p = std::env::args().nth(1).expect("uso: verboso <muxz>");
    let mut r = MuxzReader::open(&p).expect("no abre");
    let mut rep = RepeatTracker::default();
    let (mut total, mut heartbeat, mut config_rep, mut config_first) = (0usize, 0usize, 0usize, 0usize);
    let mut by_group: HashMap<&str, usize> = HashMap::new();
    let mut fam_by_group: HashMap<(&str, &str), usize> = HashMap::new();
    let mut rest: HashMap<String, usize> = HashMap::new();
    while let Some(b) = r.next_block() {
        for rec in records(&b) {
            if rec.text.is_empty() && rec.id.is_none() {
                continue;
            }
            total += 1;
            let rr = render(&rec);
            let name = rr.name.clone().unwrap_or_default();
            if is_heartbeat(&name, &rr.text) {
                heartbeat += 1;
                continue;
            }
            let g = verbose_group_for(&name, rr.family);
            let k = g.map(VerboseGroup::key).unwrap_or("(siempre)");
            *by_group.entry(k).or_default() += 1;
            *fam_by_group.entry((k, rr.family)).or_default() += 1;
            if g == Some(VerboseGroup::Config) {
                if rep.is_repeat(&name, &rr.text) { config_rep += 1 } else { config_first += 1 }
            }
            if g.is_none() {
                *rest.entry(name).or_default() += 1;
            }
        }
    }
    let pct = |n: usize| 100.0 * n as f64 / total as f64;
    println!("registros={total}  sin argumentos (siempre fuera en Todo)={heartbeat} ({:.1}%)", pct(heartbeat));
    let mut gs: Vec<_> = by_group.iter().collect();
    gs.sort_by(|a, b| b.1.cmp(a.1));
    for (k, n) in gs {
        println!("{:>10} {:6} ({:4.1}%)", k, n, pct(*n));
    }
    println!("config: {config_first} primeras/cambios se ven, {config_rep} repeticiones se ocultan ({:.1}%)", pct(config_rep));
    let mut fs: Vec<_> = fam_by_group.iter().collect();
    fs.sort();
    println!("familias por grupo:");
    for ((g, f), n) in fs {
        println!("   {g:>10} {f:<5} {n}");
    }
    let mut rs: Vec<_> = rest.into_iter().collect();
    rs.sort_by(|a, b| b.1.cmp(&a.1));
    println!("lo que queda siempre (top 15):");
    for (n, c) in rs.into_iter().take(15) {
        println!("   {c:6} {n}");
    }
}
