#!/bin/sh
# Instala las herramientas de mdlog en el contenedor andromeda (idempotente).
# Las herramientas viven en el host (~/furimodem-debug/tools) porque
# /data/local/tmp se vacía en cada reinicio del teléfono.
set -e
T="$HOME/furimodem-debug/tools"
lxc() { sudo lxc-attach -P /var/lib/andromeda/lxc -n andromeda -- "$@"; }
lxc sh -c 'mkdir -p /data/local/tmp /data/mdlog /data/debuglogger/mdlog1_config; chmod 777 /data/local/tmp'
for f in emdlogger1_new mdl_cli2 mdl_hold; do
    if ! lxc test -x "/data/local/tmp/$f"; then
        lxc sh -c "cat > /data/local/tmp/$f" < "$T/$f"
        lxc chmod 755 "/data/local/tmp/$f"
        echo "instalado $f"
    fi
done
lxc sh -c 'cd /dev; for s in "ccci_md_log_ctrl 2" "ttyC0 3" "ttyC1 7" "ccci_ccb_dhl 151" \
    "ccci_ccb_md_monitor 152" "ccci_ccb_meta 153" "ccci_ccb_ctrl 154" "ccci_raw_dhl 155"; do \
    set -- $s; [ -e $1 ] || mknod $1 c 235 $2; done; echo nodos-ok'
