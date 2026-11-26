use furimodem::{records, tracedb, MuxzReader};

fn main() {
    let p = std::env::args().nth(1).expect("uso: unknown <muxz>");
    let mut r = MuxzReader::open(&p).expect("no abre");
    let mut n = 0;
    while let Some(b) = r.next_block() {
        for rec in records(&b) {
            if let Some(id) = rec.id {
                if tracedb::name(id).is_none() && (id >> 16) > 0x1000 {
                    println!("id={id:08X} slot={:04X} len={} data={}", id >> 16, rec.length,
                             rec.text.chars().take(60).collect::<String>());
                    n += 1;
                    if n > 12 { return; }
                }
            }
        }
    }
}
