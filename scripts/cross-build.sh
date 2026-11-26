#!/bin/sh
# cross-build.sh — compila fmd-gui (y los daemons) para arm64 EN EL PORTÁTIL.
#
# No hace falta Docker: basta un gcc cruzado de Arch y un "sysroot" con las
# cabeceras y bibliotecas del propio teléfono (que es Debian/Droidian):
#
#   aarch64-linux-gnu-gcc (cross gcc + glibc del sistema)  -> linker
#   sysroot del teléfono    (gtk4/adw/glib/...)            -> cabeceras y .so
#   rust-std aarch64        (misma versión que el rustc)   -> core/std
#
# Crear el sysroot una vez (117 MB de .so + /usr/include del teléfono):
#
#   SN=$HOME/.cache/xc/root
#   mkdir -p $SN
#   ssh furios@192.0.2.10 \
#     'for f in /usr/lib/aarch64-linux-gnu/libgtk-4.so.1 \
#               /usr/lib/aarch64-linux-gnu/libadwaita-1.so.0; do ldd $f; done' \
#     | awk '/=> \//{print $3}' | xargs readlink -f | sort -u \
#     | ssh furios@192.0.2.10 'xargs readlink -f' \
#     | sed 's|^/||' > /tmp/realso.txt
#   rsync -aR --files-from=/tmp/realso.txt furios@192.0.2.10:/ $SN/
#   rsync -a furios@192.0.2.10:/usr/include/ $SN/usr/include/
#   rsync -a furios@192.0.2.10:/usr/lib/aarch64-linux-gnu/pkgconfig/ \
#            $SN/usr/lib/aarch64-linux-gnu/pkgconfig/
#   rsync -a furios@192.0.2.10:/usr/share/pkgconfig/ $SN/usr/share/pkgconfig/
#   find $SN -name '*.pc' -exec sed -i "s|=/usr|=$SN/usr|g" {} +   # prefijos
#   rm -f $SN/usr/lib/aarch64-linux-gnu/libc.so*                    # la glibc la
#   rm -f $SN/usr/lib/aarch64-linux-gnu/libc_nonshared.a            # pone el gcc
#
# Rust: la std oficial de aarch64 tiene que ser del MISMO build que el rustc
# (la de Arch no vale: "compiled by an incompatible version of rustc"). Se usa
# la toolchain oficial en $HOME/.cache/xc/toolchain:
#
#   rust-1.99.0-x86_64-unknown-linux-gnu.tar.xz        (rustc+cargo+std host)
#   rust-std-1.99.0-aarch64-unknown-linux-gnu.tar.xz   (std aarch64)
#   -> ./install.sh --prefix=$HOME/.cache/xc/toolchain --components=rustc,cargo,rust-std-x86_64-unknown-linux-gnu
#   -> ./install.sh --prefix=$HOME/.cache/xc/toolchain   (rust-std aarch64)
#
# Uso:  scripts/cross-build.sh            (los tres binarios)
#       scripts/cross-build.sh gui        (sólo fmd-gui)
set -eu

XS=${XC_CACHE:-$HOME/.cache/xc}
SN=$XS/root
TC=$XS/toolchain
REPO=$(cd "$(dirname "$0")/.." && pwd)

[ -x "$TC/bin/cargo" ] || { echo "falta $TC/bin/cargo (ver cabecera)"; exit 1; }
[ -d "$SN/usr/lib/aarch64-linux-gnu/pkgconfig" ] || { echo "falta el sysroot $SN (ver cabecera)"; exit 1; }
command -v aarch64-linux-gnu-gcc >/dev/null || { echo "falta aarch64-linux-gnu-gcc (pacman -S aarch64-linux-gnu-gcc)"; exit 1; }

export PATH=$TC/bin:$PATH
export CARGO_HOME=$REPO/debian/cargo_home
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
export PKG_CONFIG_ALLOW_CROSS=1
export PKG_CONFIG_PATH=
export PKG_CONFIG_LIBDIR=$SN/usr/lib/aarch64-linux-gnu/pkgconfig:$SN/usr/share/pkgconfig
export RUSTFLAGS="-C link-arg=-L$SN/usr/lib/aarch64-linux-gnu -C link-arg=-Wl,-rpath-link=$SN/usr/lib/aarch64-linux-gnu"

# config de cargo para compilar sin red contra vendor/
mkdir -p "$CARGO_HOME"
printf '[source.crates-io]\nreplace-with = "vendored-sources"\n\n[source.vendored-sources]\ndirectory = "%s/vendor"\n' "$REPO" > "$CARGO_HOME/config.toml"

cd "$REPO"
if [ "${1:-todo}" = gui ]; then
    cargo build --release --offline --features gui --target aarch64-unknown-linux-gnu
else
    cargo build --release --offline --features gui --target aarch64-unknown-linux-gnu \
        --bins --examples
fi
echo "--- binarios en $REPO/target/aarch64-unknown-linux-gnu/release/"
file target/aarch64-unknown-linux-gnu/release/fmd-gui | cut -d, -f1-3
