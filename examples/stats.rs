use furimodem::{records, render, MuxzReader};
use std::collections::HashMap;

fn main() {
    let p = std::env::args().nth(1).expect("uso: stats <muxz>");
    let mut r = MuxzReader::open(&p).expect("no abre");
    let mut fam: HashMap<String, usize> = HashMap::new();
    let mut names: HashMap<String, usize> = HashMap::new();
    let mut total = 0usize;
    while let Some(b) = r.next_block() {
        for rec in records(&b) {
            let rr = render(&rec);
            *fam.entry(rr.family.to_string()).or_default() += 1;
            if let Some(n) = &rr.name {
                if rr.family == "MISC" {
                    *names.entry(n.clone()).or_default() += 1;
                }
            }
            total += 1;
        }
    }
    let mut v: Vec<_> = fam.into_iter().collect();
    v.sort_by_key(|(_, c)| std::cmp::Reverse(*c));
    println!("total {total}");
    for (f, c) in v {
        println!("{f:>5} {c}");
    }
    println!("--- top NAS/LPP:");
    let mut n: Vec<_> = names.into_iter().collect();
    n.sort_by_key(|(_, c)| std::cmp::Reverse(*c));
    for (name, c) in n.iter().take(15) {
        println!("{c:>7} {name}");
    }
}
