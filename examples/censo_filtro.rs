//! Censo con el criterio "Útil" de la librería.
use furimodem::{is_useful, label, records, render, MuxzReader};
use std::collections::HashMap;

fn nombre_raw(n: &str) -> String { n.to_string() }

fn main() {
    let p = std::env::args().nth(1).expect("uso: censo_filtro <muxz>");
    let mut r = MuxzReader::open(&p).expect("no abre");
    let mut total = 0usize;
    let mut kept = 0usize;
    let mut lines = 0usize;
    let mut names: HashMap<String, usize> = HashMap::new();
    let mut prev: Option<(String, String)> = None;
    while let Some(b) = r.next_block() {
        for rec in records(&b) {
            total += 1;
            let rr = render(&rec);
            let name = rr.name.clone().unwrap_or_default();
            if !is_useful(rr.family, rr.severity, &name, &rr.text) {
                continue;
            }
            kept += 1;
            *names.entry(nombre_raw(&name)).or_default() += 1;
            let key = (name, rr.text.clone());
            if prev.as_ref() != Some(&key) {
                lines += 1;
                prev = Some(key);
            }
        }
    }
    println!("total={total} utiles={kept} lineas={lines}");
    let mut v: Vec<_> = names.into_iter().collect();
    v.sort_by_key(|(_, c)| std::cmp::Reverse(*c));
    for (l, c) in v.iter().take(30) {
        println!("{c:>8} {l}");
    }
}
