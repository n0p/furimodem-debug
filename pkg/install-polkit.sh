#!/bin/sh
# install-polkit.sh - instala el wrapper y la política para que la app pueda
# hablar con el contenedor del módem vía pkexec, sin sudo.
set -e

HERE=$(cd "$(dirname "$0")" && pwd)

# Misma ruta que el .deb: la política polkit (exec.path) apunta aquí.
echo "Instalando wrapper en /usr/libexec/furimodem-debug/fmd-lxc"
sudo install -D -o root -g root -m 755 "$HERE/fmd-lxc" /usr/libexec/furimodem-debug/fmd-lxc
sudo rm -f /usr/local/bin/fmd-lxc
# falseo LPP: estado (sólo lee) y escritura de md1img_a (ver README)
echo "Instalando fmd-modem-image, lppguard-tech.sh y s3put.py en /usr/libexec/furimodem-debug"
sudo install -o root -g root -m 755 "$HERE/fmd-modem-image" "$HERE/lppguard-tech.sh" \
    /usr/libexec/furimodem-debug/
# ayudante de subida a S3 (Python de stdlib): el fuente vive en scripts/
sudo install -o root -g root -m 755 "$HERE/../scripts/s3put.py" \
    /usr/libexec/furimodem-debug/s3put.py

echo "Instalando política polkit"
sudo install -o root -g root -m 644 \
    "$HERE/io.furios.FuriModem.policy" \
    /usr/share/polkit-1/actions/io.furios.FuriModem.policy

echo "Comprobando"
if pkexec /usr/libexec/furimodem-debug/fmd-lxc true 2>/dev/null; then
    echo "  pkexec OK"
else
    echo "  pkexec falló (¿sesión sin agente gráfico?). Prueba desde una terminal en el teléfono."
fi

echo
echo "Si prefieres no usar polkit, la alternativa es sudoers NOPASSWD:"
echo "  /etc/sudoers.d/furimodem  ->  furios ALL=(root) NOPASSWD: /usr/bin/lxc-attach -n android -- *"
