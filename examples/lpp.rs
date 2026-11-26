use furimodem::{records, render, MuxzReader};

fn main() {
    let p = std::env::args().nth(1).expect("uso: lpp <muxz>");
    let mut r = MuxzReader::open(&p).expect("no abre");
    let mut n = 0;
    while let Some(b) = r.next_block() {
        for rec in records(&b) {
            let rr = render(&rec);
            if rr.family != "LPP" { continue; }
            n += 1;
            println!("{:08X} {:<58} | {}", rr.id.unwrap_or(0), rr.name.unwrap_or_default(), rr.text);
        }
    }
    println!("-- {n} LPP");
}
