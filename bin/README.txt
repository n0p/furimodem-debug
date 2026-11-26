Binarios aarch64 para FuriPhone (FuriOS), Rust 1.99.
  fmd-ids    392 KB  estático (musl)  -> IDS, systemd user furimodem-ids
  fmd-dump   407 KB  estático (musl)  -> volcador L2
  fmd-gui    453 KB  dinámico (glibc) -> GUI GTK4 (necesita libgtk-4/Adw del sistema)

Uso:
  ./fmd-ids                 # daemon (lee logd, escribe ~/.local/share/furimodem-debug/ids.jsonl)
  ./fmd-ids --test          # 5 casos de reglas
  ./fmd-dump status
  ./fmd-dump dump LOG.muxz --out salida.txt --cats lpp,auth,handover
  ./fmd-dump capture --secs 30
  ./fmd-gui                 # GUI (FMD_SHOT=/tmp/x.png para capturarse a sí misma)
