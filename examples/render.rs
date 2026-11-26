use furimodem::{markup, records, render, MuxzReader};

fn main() {
    let p = std::env::args().nth(1).expect("uso: render <fichero.muxz>");
    let mut r = MuxzReader::open(&p).expect("no abre");
    let mut n = 0;
    let mut blocks = 0;
    while let Some(b) = r.next_block() {
        blocks += 1;
        for rec in records(&b) {
            if n < 20 {
                println!("{}", markup(&render(&rec)));
            }
            n += 1;
        }
    }
    println!("-- bloques={blocks} registros={n}");
}
