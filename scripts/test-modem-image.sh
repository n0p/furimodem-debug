#!/bin/sh
# test-modem-image.sh - pruebas de pkg/fmd-modem-image (escritura de md1img) y
# de las líneas serie/falseo/pendiente-reinicio/pendiente-de de
# pkg/lppguard-tech.sh, con el contrato de /run/md1img/ que comparten las apps
# que escriben md1img (write.lock, pending, stock-sha256).
#
#   scripts/test-modem-image.sh                 # desde furimodem-debug-rs
#   FW=/ruta/furimodem-fw-fun scripts/test-modem-image.sh
#   SH=dash scripts/test-modem-image.sh         # con otro intérprete
#
# Se ejecuta en el PC, como usuario normal, contra ficheros temporales que
# hacen de partición, de imagen de serie, de /run/md1img y de
# /proc/cmdline (FMD_* y LPPGUARD_*, que los scripts sólo aceptan sin root).
# Nunca abre un dispositivo de bloques: se niega a correr como root o en el
# teléfono.
#
# fmd-modem-image se prueba con imágenes sintéticas pequeñas (misma cabecera
# md1img); las líneas de estado necesitan las imágenes de verdad de
# furimodem-fw-fun (orig/modem.img y build/modem-patched.img), y si no están
# esas pruebas se saltan.
# Las comprobaciones van entre comillas simples a eval (se expanden al evaluar).
# shellcheck disable=SC2016,SC2034
set -u

HERE=$(cd "$(dirname "$0")/.." && pwd)
FW=${FW:-$HERE/../furimodem-fw-fun}
SH=${SH:-sh}
HELPER=$HERE/pkg/fmd-modem-image
STATUS=$HERE/pkg/lppguard-tech.sh

[ "$(id -u)" != 0 ] || { echo "no ejecutar como root"; exit 2; }
[ ! -e /dev/disk/by-partlabel/md1img_a ] ||
    { echo "hay md1img_a: esto parece el teléfono; las pruebas van en el PC"; exit 2; }

T=$(mktemp -d "${TMPDIR:-/tmp}/test-modem-image.XXXXXX")
trap 'rm -rf "$T"' EXIT

PASS=0 FAIL=0 SKIP=0
ok()   { PASS=$((PASS + 1)); echo "  ok     $1"; }
ko()   { FAIL=$((FAIL + 1)); echo "  FALLO  $1"; sed 's/^/           | /' "$T/out" "$T/err" 2>/dev/null; }
skip() { SKIP=$((SKIP + 1)); echo "  salto  $1"; }
si()   { _si=$1; shift; if "$@"; then ok "$_si"; else ko "$_si"; fi; }   # si <desc> <cmd...>

sha() { sha256sum < "$1" | cut -c1-64; }
shah() { head -c "$2" "$1" | sha256sum | cut -c1-64; }   # primeros <n> bytes
mtime() { stat -c %y "$1"; }
ultima() { tail -n 1 "$T/out"; }
tiene() { grep -q -- "$1" "$T/out"; }       # tiene <regex>
linea() { grep -qx -- "$1" "$T/out"; }      # linea <línea exacta>
rc_es() { [ "$(cat "$T/rc")" = "$1" ]; }

# --- imágenes sintéticas: cabecera md1img de la de serie + datos aleatorios --
N=$((2 * 1024 * 1024 + 1234))      # no múltiplo de 1M: prueba el último bloque de dd
cab() {  # cab <nombre>: 52 bytes (magic, tamaño, nombre, 0xff.., magic extendido)
    printf '\210\026\210\130\100\173\367\001'
    printf '%s' "$1"; head -c $((32 - ${#1})) /dev/zero
    head -c 4 /dev/zero; printf '\377\377\377\377\211\026\211\130'
}
mkimg() {  # mkimg <fichero> <bytes> [nombre]
    { cab "${3:-md1rom}"; head -c $(($2 - 52)) /dev/urandom; } > "$1"
}
mkimg "$T/stock.img" $N
mkimg "$T/patched.img" $N
mkimg "$T/grande.img" $((N + 1))
mkimg "$T/md1dsp.img" $N md1dsp
cp "$T/patched.img" "$T/sin-magic.img"
printf 'XXXX' | dd of="$T/sin-magic.img" conv=notrunc 2>/dev/null
PSIZE=$((8 * 1024 * 1024))
partir() {  # partir <imagen>: partición falsa = imagen + relleno + "COLA" al final
    cp "$1" "$T/part"; truncate -s $PSIZE "$T/part"
    printf 'COLA' | dd of="$T/part" bs=1 seek=$((PSIZE - 4)) conv=notrunc 2>/dev/null
}
cola_intacta() { [ "$(tail -c 4 "$T/part")" = COLA ] && [ "$(stat -c %s "$T/part")" = $PSIZE ]; }
echo "androidboot.mode=normal androidboot.slot_suffix=_a androidboot.slot=a quiet" > "$T/cmdline-a"
echo "androidboot.slot_suffix=_b androidboot.slot=b" > "$T/cmdline-b"
echo "console=ttyS0 quiet" > "$T/cmdline-sin"

# PATH falso: dd que estropea lo escrito o que falla; id que dice ser root
mkdir "$T/shim" "$T/shim-root"
REALDD=$(command -v dd)
cat > "$T/shim/dd" <<EOF
#!/bin/sh
for a in "\$@"; do case "\$a" in of=*) of=\${a#of=} ;; esac; done
if [ -n "\${of:-}" ] && [ "\${FAKE_DD:-}" = falla ]; then
    echo "dd: error writing '\$of': Input/output error" >&2; exit 1
fi
[ -z "\${of:-}" ] || [ "\${FAKE_DD:-}" != lento ] || sleep 1
"$REALDD" "\$@" || exit \$?
if [ -n "\${of:-}" ] && [ "\${FAKE_DD:-}" = estropea ]; then
    printf X | "$REALDD" of="\$of" bs=1 seek=4096 conv=notrunc 2>/dev/null
fi
exit 0
EOF
printf '#!/bin/sh\necho 0\n' > "$T/shim-root/id"
chmod +x "$T/shim/dd" "$T/shim-root/id"

fmi() {  # fmi [VAR=valor...] -- <args>: fmd-modem-image con rutas de prueba
    for _fmi; do   # "--" -> "$SH" "$HELPER" (los VAR=valor quedan delante, para env)
        shift
        if [ "$_fmi" = -- ]; then set -- "$@" "$SH" "$HELPER"; else set -- "$@" "$_fmi"; fi
    done
    env FMD_MODEM_PART="$T/part" FMD_MODEM_STOCK="$T/stock.img" FMD_RUN_DIR="$T/run" \
        FMD_CMDLINE="$T/cmdline-a" "$@" > "$T/out" 2> "$T/err"
    echo $? > "$T/rc"
}
contrato() {  # "paso: " ... y una sola línea final ok:/error: con su código; stderr vacío
    n=$(wc -l < "$T/out")
    [ "$n" -ge 1 ] || return 1
    ! head -n $((n - 1)) "$T/out" | grep -qv '^paso: ' || return 1
    [ ! -s "$T/err" ] || return 1
    case "$(ultima)" in
        "ok: "*) rc_es 0 ;;
        "error: "*) rc_es 1 ;;
        *) return 1 ;;
    esac
}
es_ok() { contrato && case "$(ultima)" in "ok: "*) true ;; *) false ;; esac; }
es_error() { contrato && case "$(ultima)" in "error: "*) true ;; *) false ;; esac; }
sin_tocar() {  # la partición sigue igual que <sha>
    [ "$(shah "$T/part" $N)" = "$1" ] && cola_intacta
}

S_STOCK=$(sha "$T/stock.img")
S_PATCH=$(sha "$T/patched.img")
MARCA=$T/run/pending
LOCK=$T/run/write.lock
marca_es() { [ "$(cat "$MARCA")" = "$1 furimodem-debug" ]; }   # "<sha> <app>"
otra_app() {  # otra_app <nombre>: otra app con el cerrojo de escritura, de fondo
    mkdir -p "$T/run"
    # shellcheck disable=SC2016
    sh -c 'exec 9>> "$1"; flock -n 9 || exit 1; printf "%s\n" "$2" >&9; exec sleep 30' sh "$LOCK" "$1" &
    BG=$!
    while flock -n "$LOCK" true; do sleep 0.1; done
}

echo "fmd-modem-image ($SH)"

partir "$T/patched.img"
fmi -- stock
si "stock: ok, acaba en «reinicia para aplicar»" \
    eval 'es_ok && case "$(ultima)" in *"reinicia para aplicar") true ;; *) false ;; esac'
si "stock: la partición tiene la imagen de serie, relleno intacto" sin_tocar "$S_STOCK"
si "stock: marca pendiente «<sha nuevo> furimodem-debug»" marca_es "$S_STOCK"
si "stock: directorio compartido 755 con write.lock" \
    eval '[ "$(stat -c %a "$T/run")" = 755 ] && [ -f "$LOCK" ]'
si "stock: no deja temporales en el directorio de /run" \
    eval '[ -z "$(find "$T/run" -name "img.*")" ]'

M0=$(mtime "$T/part")
fmi -- stock
si "stock otra vez: ok sin escribir, avisa del reinicio pendiente" \
    eval 'es_ok && tiene "no se escribe nada" && tiene "reinicia para aplicar" && ! tiene "^paso: escribiendo"'
si "stock otra vez: partición sin tocar (mtime igual)" eval '[ "$(mtime "$T/part")" = "$M0" ]'
rm -f "$MARCA"
fmi -- stock
si "stock otra vez sin marca: ok sin escribir y sin pedir reinicio" \
    eval 'es_ok && tiene "no se escribe nada" && ! tiene "reinicia" && [ ! -e "$MARCA" ]'

fmi -- apply "$T/patched.img"
si "apply: ok, acaba en «reinicia para aplicar»" \
    eval 'es_ok && case "$(ultima)" in *"reinicia para aplicar") true ;; *) false ;; esac'
si "apply: la partición tiene la imagen nueva, relleno intacto" sin_tocar "$S_PATCH"
si "apply: marca pendiente «<sha nuevo> furimodem-debug»" marca_es "$S_PATCH"
M0=$(mtime "$T/part")
fmi -- apply "$T/patched.img"
si "apply la misma: ok sin escribir" eval 'es_ok && tiene "no se escribe nada" && [ "$(mtime "$T/part")" = "$M0" ]'

# --si-es <sha>: sólo escribe si md1img_a sigue teniendo lo confirmado
# (aquí la partición tiene la parcheada)
fmi -- --si-es "$S_STOCK" stock
si "--si-es con otro sha: error «ha cambiado», no escribe" eval 'es_error && tiene "ha cambiado"'
si "--si-es con otro sha: partición sin tocar" sin_tocar "$S_PATCH"
fmi -- --si-es "$S_PATCH" stock
si "--si-es con el sha actual: escribe la de serie" eval 'es_ok && tiene "reinicia para aplicar"'
si "--si-es con el sha actual: la partición tiene la de serie" sin_tocar "$S_STOCK"
fmi -- --si-es "$S_PATCH" stock
si "--si-es distinto pero ya está la imagen pedida: ok sin escribir" eval 'es_ok && tiene "no se escribe nada"'
fmi -- --si-es zz stock
si "--si-es malformado: error" eval 'es_error && tiene "64 caracteres"'
fmi -- --si-es
si "--si-es sin valor: error de uso" eval 'es_error && tiene "uso:"'
fmi -- --si-es "$S_STOCK" apply "$T/patched.img"
si "--si-es con apply: escribe la parcheada" eval 'es_ok && tiene "reinicia para aplicar"'
si "--si-es con apply: la partición vuelve a la parcheada" sin_tocar "$S_PATCH"

fmi -- apply "$T/grande.img"
si "apply tamaño distinto: error" eval 'es_error && tiene "bytes"'
si "apply tamaño distinto: partición sin tocar" sin_tocar "$S_PATCH"
fmi -- apply "$T/md1dsp.img"
si "apply otro nombre en la cabecera (md1dsp): error" eval 'es_error && tiene "cabecera"'
fmi -- apply "$T/sin-magic.img"
si "apply sin magic md1img: error" eval 'es_error && tiene "cabecera"'
si "apply cabecera mala: partición sin tocar" sin_tocar "$S_PATCH"
fmi -- apply "$T/no-existe.img"
si "apply imagen que no existe: error" es_error
fmi -- apply "patched.img"
si "apply ruta relativa: error" eval 'es_error && tiene "absoluta"'
fmi -- apply "$T/part"
si "apply la propia partición: error (no es una imagen del mismo tamaño)" es_error

partir "$T/patched.img"
fmi FMD_CMDLINE="$T/cmdline-b" -- stock
si "slot b: error que nombra el slot" eval 'es_error && tiene "slot b"'
si "slot b: partición sin tocar" sin_tocar "$S_PATCH"
fmi FMD_CMDLINE="$T/cmdline-sin" -- stock
si "sin androidboot.slot: error" eval 'es_error && tiene "slot"'
fmi FMD_CMDLINE="$T/cmdline-b" -- apply "$T/stock.img"
si "slot b con apply: error" es_error
si "slot b: partición sin tocar" sin_tocar "$S_PATCH"

fmi FMD_MODEM_PART="$T/no-hay-particion" -- stock
si "sin partición: error" eval 'es_error && tiene "no existe la partición"'
si "sin partición: no la crea" eval '[ ! -e "$T/no-hay-particion" ]'
fmi FMD_MODEM_STOCK="$T/no-hay-serie.img" -- stock
si "sin imagen de serie: error" eval 'es_error && tiene "krypton-modem-image"'
fmi FMD_MODEM_STOCK="$T/no-hay-serie.img" -- apply "$T/patched.img"
si "sin imagen de serie, apply: error (no hay con qué comparar)" es_error
si "sin serie: partición sin tocar" sin_tocar "$S_PATCH"

rm -f "$MARCA"
fmi PATH="$T/shim:$PATH" FAKE_DD=estropea -- stock
si "lectura de vuelta distinta: error" eval 'es_error && tiene "lectura de vuelta no coincide"'
si "lectura de vuelta distinta: dice cómo restaurar" \
    eval 'tiene "fmd-modem-image stock" && tiene "flash-modemimage"'
si "lectura de vuelta distinta: no deja marca de reinicio" eval '[ ! -e "$MARCA" ]'
si "lectura de vuelta distinta: no reintenta (un solo «escribiendo»)" \
    eval '[ "$(grep -c "^paso: escribiendo" "$T/out")" = 1 ]'
partir "$T/patched.img"
fmi PATH="$T/shim:$PATH" FAKE_DD=falla -- stock
si "dd falla: error con el mensaje de dd y cómo restaurar" \
    eval 'es_error && tiene "Input/output error" && tiene "flash-modemimage"'

# cerrojo compartido con las otras apps (lppguard): write.lock en /run/md1img
partir "$T/patched.img"
printf '%s lppguard\n' "$S_PATCH" > "$MARCA"
otra_app lppguard
INO=$(stat -c %i "$LOCK")
fmi -- stock
si "otra app con write.lock: error exacto" \
    eval 'es_error && [ "$(ultima)" = "error: otra app está escribiendo md1img; espera a que acabe" ]'
si "otra app con write.lock: no lee ni escribe la partición" \
    eval 'sin_tocar "$S_PATCH" && ! tiene "^paso: leyendo" && ! tiene "^paso: escribiendo"'
si "otra app con write.lock: su marca pendiente sigue igual" \
    eval '[ "$(cat "$MARCA")" = "$S_PATCH lppguard" ]'
si "otra app con write.lock: el fichero del cerrojo no se trunca ni se cambia" \
    eval '[ "$(cat "$LOCK")" = lppguard ] && [ "$(stat -c %i "$LOCK")" = "$INO" ]'
fmi -- apply "$T/stock.img"
si "otra app con write.lock, apply: mismo error" eval 'es_error && tiene "otra app está escribiendo md1img"'
kill $BG 2>/dev/null; wait $BG 2>/dev/null
fmi -- stock
si "cerrojo libre: escribe y la marca pasa a furimodem-debug" eval 'es_ok && sin_tocar "$S_STOCK"'
si "cerrojo libre: marca «<sha> furimodem-debug»" marca_es "$S_STOCK"
si "cerrojo libre: mismo write.lock (mismo inodo, sin truncar)" \
    eval '[ "$(stat -c %i "$LOCK")" = "$INO" ] && [ "$(cat "$LOCK")" = lppguard ]'
# y al revés: mientras fmd-modem-image escribe, otra app no consigue el cerrojo
partir "$T/patched.img"
fmi PATH="$T/shim:$PATH" FAKE_DD=lento -- stock &
FG=$!
while ! grep -q '^paso: escribiendo' "$T/out" 2>/dev/null; do sleep 0.1; done
if flock -n "$LOCK" true; then OTRA=libre; else OTRA=ocupado; fi
wait $FG
si "durante la escritura el cerrojo está cogido para las demás apps" eval '[ "$OTRA" = ocupado ] && es_ok'
partir "$T/stock.img"
printf '%s lppguard\n' "$S_STOCK" > "$MARCA"
fmi -- stock
si "pendiente de otra app con la misma imagen: no escribe y dice de quién" \
    eval 'es_ok && tiene "no se escribe nada" && tiene "(de lppguard)" && tiene "reinicia para aplicar"'
si "pendiente de otra app con la misma imagen: su marca sigue" \
    eval '[ "$(cat "$MARCA")" = "$S_STOCK lppguard" ]'
partir "$T/patched.img"

for u in "" "borrar" "apply" "stock extra"; do
    # shellcheck disable=SC2086
    fmi -- $u
    si "uso incorrecto «$u»: error" eval 'es_error && tiene "uso:"'
done

rm -rf "$T/run"
env -u FMD_MODEM_PART "$SH" "$HELPER" stock > "$T/out" 2> "$T/err"; echo $? > "$T/rc"
si "sin root y sin FMD_MODEM_PART: error «hace falta root»" eval 'es_error && tiene "hace falta root"'
fmi PATH="$T/shim-root:$PATH" -- stock
si "como root se ignoran FMD_*: va a /proc/cmdline o md1img_a real y falla" \
    eval 'es_error && grep -q -e "/proc/cmdline" -e "/dev/disk/by-partlabel/md1img_a" "$T/out"'
si "como root se ignoran FMD_*: ni la partición falsa ni el /run falso se tocan" \
    eval 'sin_tocar "$S_PATCH" && [ ! -e "$T/run" ]'

# --- lppguard-tech.sh: líneas de estado -------------------------------------
echo "lppguard-tech.sh ($SH)"
REAL_STOCK=$FW/orig/modem.img
REAL_PATCH=$FW/build/modem-patched.img
if [ -f "$FW/scripts/lppguard-tech.sh" ]; then
    si "pkg/lppguard-tech.sh es copia al día de furimodem-fw-fun/scripts/" \
        eval 'grep -v "^# COPIA:" "$STATUS" | cmp -s - "$FW/scripts/lppguard-tech.sh"'
    if [ "$FAIL" -gt 0 ] && ! grep -v "^# COPIA:" "$STATUS" | cmp -s - "$FW/scripts/lppguard-tech.sh"; then
        echo "           para copiarla: { sed -n 1p \"\$FW/scripts/lppguard-tech.sh\"; grep '^# COPIA:' pkg/lppguard-tech.sh;"
        echo "           sed 1d \"\$FW/scripts/lppguard-tech.sh\"; } > pkg/lppguard-tech.sh.new && mv pkg/lppguard-tech.sh.new pkg/lppguard-tech.sh"
    fi
else
    skip "copia de lppguard-tech.sh (no está $FW)"
fi

if [ ! -f "$REAL_STOCK" ] || [ ! -f "$REAL_PATCH" ]; then
    skip "líneas de estado (faltan $REAL_STOCK o $REAL_PATCH)"
else
    cp "$REAL_STOCK" "$T/serie.img"
    rm -rf "$T/run"
    st() {  # st [VAR=valor...]: lppguard-tech.sh all con rutas de prueba
        # shellcheck disable=SC2086
        env LPPGUARD_STOCK="$T/serie.img" LPPGUARD_RUN="$T/run" LPPGUARD_CMDLINE="$T/cmdline-a" \
            LPPGUARD_AGPS_CONF="$T/no-hay-agps.xml" "$@" "$SH" "$STATUS" all > "$T/out" 2> "$T/err"
        echo $? > "$T/rc"
    }
    tres() {  # las tres líneas, una vez cada una y con valores válidos, y
              # pendiente-de sólo (y una vez) con pendiente-reinicio: si
        [ "$(grep -c '^serie: ' "$T/out")" = 1 ] && [ "$(grep -c '^falseo: ' "$T/out")" = 1 ] &&
            [ "$(grep -c '^pendiente-reinicio: ' "$T/out")" = 1 ] &&
            grep -Eqx 'serie: (si|no|desconocido)' "$T/out" &&
            grep -Eqx 'falseo: (activo|desactivado|desconocido)' "$T/out" &&
            grep -Eqx 'pendiente-reinicio: (si|no)' "$T/out" || return 1
        if linea "pendiente-reinicio: si"; then
            [ "$(grep -c '^pendiente-de: ' "$T/out")" = 1 ] && grep -Eqx 'pendiente-de: [A-Za-z0-9._-]+' "$T/out"
        else
            ! grep -q '^pendiente-de:' "$T/out"
        fi
    }

    st LPPGUARD_IMG="$REAL_STOCK"
    si "imagen de serie: serie si, falseo desactivado, sin reinicio pendiente" \
        eval 'rc_es 0 && tres && linea "serie: si" && linea "falseo: desactivado" && linea "pendiente-reinicio: no"'
    si "imagen de serie: veredicto gnss INACTIVA" tiene "^veredicto gnss: INACTIVA"
    si "cache del sha de serie creada (tamaño mtime inodo sha ruta)" \
        eval 'read -r a b c d e < "$T/run/stock-sha256" && [ "$a $b $c" = "$(stat -L -c "%s %Y %i" "$T/serie.img")" ] && [ "$d" = "$(sha "$T/serie.img")" ] && [ "$e" = "$T/serie.img" ]'
    st LPPGUARD_IMG="$REAL_PATCH"
    si "imagen parcheada: serie no, falseo activo, sin reinicio pendiente" \
        eval 'rc_es 0 && tres && linea "serie: no" && linea "falseo: activo" && linea "pendiente-reinicio: no"'
    si "imagen parcheada: veredicto gnss ACTIVA (0,0)" tiene "^veredicto gnss: ACTIVA.*lat=0 lon=0"

    mkdir -p "$T/run"; echo "$(sha "$REAL_PATCH") furimodem-debug" > "$T/run/pending"
    st LPPGUARD_IMG="$REAL_PATCH"
    si "parcheada con marca: pendiente-reinicio si, pendiente-de furimodem-debug" \
        eval 'tres && linea "falseo: activo" && linea "pendiente-reinicio: si" && linea "pendiente-de: furimodem-debug"'
    si "pendiente-de va justo detrás de pendiente-reinicio" \
        eval '[ "$(grep -A1 "^pendiente-reinicio: " "$T/out" | tail -n 1)" = "pendiente-de: furimodem-debug" ]'
    echo "$(sha "$REAL_STOCK") lppguard" > "$T/run/pending"
    st LPPGUARD_IMG="$REAL_STOCK"
    si "serie con marca de lppguard: pendiente-reinicio si, pendiente-de lppguard" \
        eval 'tres && linea "serie: si" && linea "falseo: desactivado" && linea "pendiente-reinicio: si" && linea "pendiente-de: lppguard"'
    sha "$REAL_STOCK" > "$T/run/pending"
    st LPPGUARD_IMG="$REAL_STOCK"
    si "marca sin app (formato viejo): pendiente-de desconocido" \
        eval 'tres && linea "pendiente-reinicio: si" && linea "pendiente-de: desconocido"'
    echo "$(sha "$REAL_STOCK") app;rm -rf" > "$T/run/pending"
    st LPPGUARD_IMG="$REAL_STOCK"
    si "marca con un nombre de app raro: pendiente-de desconocido" \
        eval 'tres && linea "pendiente-de: desconocido"'
    rm -f "$T/run/pending"
    st LPPGUARD_IMG="$REAL_STOCK"
    si "sin marca: pendiente-reinicio no y sin pendiente-de" \
        eval 'tres && linea "pendiente-reinicio: no" && ! tiene "^pendiente-de:"'
    st LPPGUARD_IMG="$REAL_PATCH"
    si "veredicto ecid en «all»: RECHAZA, método no soportado" \
        tiene "^veredicto ecid: RECHAZA - locationError requestedMethodNotSupported$"

    # la cache se usa: con un sha falso en ella, la de serie deja de reconocerse...
    read -r a b c d e < "$T/run/stock-sha256"
    echo "$a $b $c 0000000000000000000000000000000000000000000000000000000000000000 $e" > "$T/run/stock-sha256"
    st LPPGUARD_IMG="$REAL_STOCK"
    si "cache: se usa sin recalcular (sha falso en la cache -> serie no)" linea "serie: no"
    # ...y si cambia el mtime del fichero de serie, se recalcula
    touch -d '2001-01-01 00:00:00' "$T/serie.img"
    st LPPGUARD_IMG="$REAL_STOCK"
    si "cache: otro mtime -> se recalcula (serie si)" linea "serie: si"
    si "cache: actualizada con el sha bueno" eval '[ "$(cut -d" " -f4 "$T/run/stock-sha256")" = "$(sha "$T/serie.img")" ]'
    chmod 000 "$T/run"
    st LPPGUARD_IMG="$REAL_STOCK"
    chmod 755 "$T/run"
    si "cache sin poder escribir: sigue funcionando" eval 'rc_es 0 && linea "serie: si" && [ ! -s "$T/err" ]'

    st LPPGUARD_IMG="$REAL_PATCH" LPPGUARD_STOCK="$T/no-hay-serie.img"
    si "sin imagen de serie: serie desconocido, falseo activo igualmente" \
        eval 'tres && linea "serie: desconocido" && linea "falseo: activo"'
    st LPPGUARD_IMG="$REAL_STOCK" LPPGUARD_STOCK="$T/no-hay-serie.img"
    si "sin imagen de serie, imagen original: falseo desactivado (A-GNSS normal)" \
        eval 'tres && linea "serie: desconocido" && linea "falseo: desactivado"'
    head -c 4096 /dev/urandom > "$T/basura.img"
    st LPPGUARD_IMG="$T/basura.img"
    si "sin cabecera md1rom: sale con 2 y las tres líneas en desconocido" \
        eval 'rc_es 2 && tres && linea "serie: desconocido" && linea "falseo: desconocido" && linea "pendiente-reinicio: no"'

    # partición falsa + fmd-modem-image + estado, de punta a punta
    PSIZE=$((70 * 1024 * 1024))
    partir "$REAL_PATCH"
    rm -rf "$T/run"
    st LPPGUARD_PART="$T/part"
    si "partición parcheada: serie no, falseo activo, sin reinicio" \
        eval 'rc_es 0 && tres && linea "serie: no" && linea "falseo: activo" && linea "pendiente-reinicio: no"'
    fmi FMD_MODEM_STOCK="$T/serie.img" -- stock
    si "fmd-modem-image stock con la imagen de serie real: ok" es_ok
    st LPPGUARD_PART="$T/part"
    si "tras stock: serie si, falseo desactivado, pendiente-reinicio si, pendiente-de furimodem-debug" \
        eval 'tres && linea "serie: si" && linea "falseo: desactivado" && linea "pendiente-reinicio: si" && linea "pendiente-de: furimodem-debug"'
    si "tras stock: imagen original" tiene "^imagen: original sha256=$(sha "$T/serie.img")"
    fmi FMD_MODEM_STOCK="$T/serie.img" -- apply "$REAL_PATCH"
    si "fmd-modem-image apply de la parcheada real: ok" es_ok
    st LPPGUARD_PART="$T/part"
    si "tras apply: serie no, falseo activo, pendiente-reinicio si" \
        eval 'tres && linea "serie: no" && linea "falseo: activo" && linea "pendiente-reinicio: si"'
    si "stock-sha256 compartido: fmd-modem-image no lo toca y lppguard-tech.sh lo usa" \
        eval '[ "$(cut -d" " -f4 "$T/run/stock-sha256")" = "$(sha "$T/serie.img")" ]'
    st LPPGUARD_PART="$T/part" LPPGUARD_CMDLINE="$T/cmdline-b"
    si "slot b: falseo desconocido y aviso" \
        eval 'tres && linea "falseo: desconocido" && tiene "^aviso: el telefono arranca del slot b"'
    si "como root se ignoran LPPGUARD_STOCK/RUN/CMDLINE (id falso): ni marca ni serie de prueba" \
        eval 'st LPPGUARD_IMG="$REAL_PATCH" PATH="$T/shim-root:$PATH"; [ -e "$T/run/pending" ] && tres && linea "pendiente-reinicio: no" && linea "serie: desconocido"'
fi

echo
echo "resultado: $PASS ok, $FAIL fallos, $SKIP saltadas"
[ "$FAIL" -eq 0 ]
