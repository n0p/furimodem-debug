#!/bin/sh
# COPIA: el original (el que manda) es furimodem-fw-fun/scripts/lppguard-tech.sh.
# COPIA: No editar aquí: cambiarlo allí y volver a copiarlo (README, «Falseo LPP»).
# COPIA: scripts/test-modem-image.sh comprueba que esta copia está al día.
# lppguard-tech.sh — evalua, SOLO LEYENDO, que hace la imagen de modem que hay
# flasheada de verdad con cada metodo LPP, y da un veredicto por tecnica.
#
#   lppguard-tech.sh <gnss|em|cellid|ecid|otdoa|epdu|nr|caps|tst|all>
#
# Pensado para el anfitrion del telefono (FuriOS), como root (si no es root
# usa `sudo -n`, igual que flash_state() de lppguard-gui). NO se ejecuta dentro
# del contenedor android, NO escribe nada, NO manda AT, NO habla con la red ni
# con ningun core: todo sale de la particion md1img y de ficheros locales, asi
# que vale igual en cualquier red.
#
# Que lee:
#   * md1img_a: sha256 de los primeros 63018064 B (lectura de vuelta, como
#     flash_state()) y los bytes de cada punto de parcheo (P0..P9), de modo que
#     tambien clasifica imagenes que no esten en la tabla de hashes;
#   * /usr/share/modem-image/modem.img (paquete krypton-modem-image): la imagen
#     de serie, para saber si md1img_a es ella. Su sha256 se calcula aqui (no
#     hay hash fijo: vale para futuras versiones del paquete) y se guarda en
#     /run/md1img/stock-sha256 con tamano, mtime e inodo del fichero;
#   * /run/md1img/pending: "<sha256> <app>", la marca que deja la app que
#     escribio la particion (fmd-modem-image de furimodem-debug, lppguard...)
#     tras verificar la escritura; se borra sola al reiniciar (/run es tmpfs);
#   * /proc/cmdline: slot activo (si no es "a", md1img_a no es la que arranca);
#   * agps_profiles_conf2.xml del contenedor (solo para LPPe/EPDU: cp_lppe_enable).
# Lo unico que escribe es esa cache del sha256 de la imagen de serie.
#
# /run/md1img/ (root, 755) es el directorio que comparten todas las apps que
# escriben md1img (furimodem-debug, lppguard): write.lock (flock no
# bloqueante mientras se escribe), pending y stock-sha256. Este script no
# toma el cerrojo: solo lee.
#
# Salida: lineas cortas "clave: valor" y una por tecnica
#   "veredicto <tecnica>: <ESTADO> - <texto>"
# ESTADO: ACTIVA INACTIVA RECHAZA MINIMIZA REAL SIN-EFECTO REENVIA-AL-AP
#         PROTEGIDO RIESGO PARCIAL DESCONOCIDO
# Siempre (tambien si no se puede leer la particion) salen estas tres, que
# fmd-gui y lppguard leen tal cual:
#   serie: si|no|desconocido          md1img_a == imagen de serie del sistema
#   falseo: activo|desactivado|desconocido
#                                     activo = A-GNSS contesta una posicion
#                                     fija (P0+P1); desactivado = imagen de
#                                     serie o A-GNSS normal; desconocido = sin
#                                     lectura, imagen incoherente o slot != a
#   pendiente-reinicio: si|no         existe /run/md1img/pending
# y, solo con pendiente-reinicio: si, una cuarta:
#   pendiente-de: <app>               la app que escribio (segundo campo de
#                                     pending), o "desconocido"
# Codigo de salida (tecnica unica): 0 protege, 1 no protege, 2 error de lectura.
# Con "all": 0 si se pudo leer, 2 si no.
#
# Entorno, SOLO si no se es root (como root se ignoran todas y el PATH se
# fija: lo lanzan pkexec o sudo y no se puede redirigir a otro sitio):
# LPPGUARD_PART (particion), LPPGUARD_IMG (evaluar un fichero en vez de la
# particion), LPPGUARD_AGPS_CONF, LPPGUARD_STOCK (imagen de serie),
# LPPGUARD_RUN (en vez de /run/md1img), LPPGUARD_CMDLINE (en vez de
# /proc/cmdline).
set -u

TECH=${1:-all}
PART=/dev/disk/by-partlabel/md1img_a
IMGFILE=
AGPS_CONF=/android/vendor/etc/gnss/agps_profiles_conf2.xml
SIZE=63018064
STOCK=/usr/share/modem-image/modem.img
RUNDIR=/run/md1img
CMDLINE=/proc/cmdline
if [ "$(id -u)" = 0 ]; then
  ROOT=1
  PATH=/usr/sbin:/usr/bin:/sbin:/bin
  export PATH
else
  ROOT=0
  PART=${LPPGUARD_PART:-$PART}
  IMGFILE=${LPPGUARD_IMG:-}
  AGPS_CONF=${LPPGUARD_AGPS_CONF:-$AGPS_CONF}
  STOCK=${LPPGUARD_STOCK:-$STOCK}
  RUNDIR=${LPPGUARD_RUN:-$RUNDIR}
  CMDLINE=${LPPGUARD_CMDLINE:-$CMDLINE}
fi

case "$TECH" in
  gnss|em|cellid|ecid|otdoa|epdu|lppe|nr|caps|tst|all) ;;
  *) echo "uso: $0 <gnss|em|cellid|ecid|otdoa|epdu|nr|caps|tst|all>"; exit 2 ;;
esac
[ "$TECH" = lppe ] && TECH=epdu

if [ -n "$IMGFILE" ]; then SRC=$IMGFILE; else SRC=$PART; fi
rd() {  # lectura privilegiada solo si hace falta (nunca escribe)
  if [ -n "$IMGFILE" ] || [ "$ROOT" = 1 ] || [ -r "$SRC" ]; then "$@"; else sudo -n "$@"; fi
}

# --- falseo / imagen de serie / reinicio (lineas que lee fmd-gui) -----------
PENDIENTE=no; PENDIENTE_DE=
if [ -e "$RUNDIR/pending" ]; then
  PENDIENTE=si
  # "<sha256> <app>"; un nombre que no sea [A-Za-z0-9._-] no se repite tal cual
  PENDIENTE_DE=$(sed -n '1s/^[0-9a-f]\{64\}[[:space:]]\{1,\}\([A-Za-z0-9._-]\{1,64\}\)[[:space:]]*$/\1/p' \
    "$RUNDIR/pending" 2>/dev/null)
  [ -n "$PENDIENTE_DE" ] || PENDIENTE_DE=desconocido
fi
lineas_estado() {  # lineas_estado <serie> <falseo>
  echo "serie: $1"
  echo "falseo: $2"
  echo "pendiente-reinicio: $PENDIENTE"
  [ "$PENDIENTE" = no ] || echo "pendiente-de: $PENDIENTE_DE"
}
stock_sha() {  # sha256 de la imagen de serie, con cache por tamano+mtime+inodo
  [ -f "$STOCK" ] && [ -r "$STOCK" ] || return 1
  clave=$(stat -L -c '%s %Y %i' "$STOCK" 2>/dev/null) || return 1
  cache=$RUNDIR/stock-sha256      # "<tamano> <mtime> <inodo> <sha256> <ruta>"
  if [ -f "$cache" ] && read -r c1 c2 c3 csha cruta 2>/dev/null < "$cache" &&
     [ "$c1 $c2 $c3" = "$clave" ] && [ "$cruta" = "$STOCK" ] && [ ${#csha} -eq 64 ]; then
    case "$csha" in *[!0-9a-f]*) ;; *) echo "$csha"; return 0 ;; esac
  fi
  s=$(sha256sum < "$STOCK" 2>/dev/null | cut -c1-64)
  [ ${#s} -eq 64 ] || return 1
  # la cache es opcional: si no se puede escribir, se recalcula la proxima vez
  [ -d "$RUNDIR" ] || { mkdir -p "$RUNDIR" && chmod 755 "$RUNDIR"; } 2>/dev/null
  if [ -d "$RUNDIR" ] && [ -w "$RUNDIR" ]; then
    { printf '%s %s %s\n' "$clave" "$s" "$STOCK" > "$cache.$$" &&
      mv -f "$cache.$$" "$cache"; } 2>/dev/null || rm -f "$cache.$$" 2>/dev/null
  fi
  echo "$s"
}
slot_activo() {  # androidboot.slot=a o androidboot.slot_suffix=_a
  tr ' ' '\n' < "$CMDLINE" 2>/dev/null |
    sed -n -e 's/^androidboot\.slot=//p' -e 's/^androidboot\.slot_suffix=_//p' | head -n 1
}
hexat() {  # hexat <offset> <n>  -> bytes en hex
  rd dd if="$SRC" bs=1 skip="$1" count="$2" 2>/dev/null | od -An -tx1 | tr -d ' \n'
}
va() {     # va <VA en hex sin 0x> <n>
  hexat $(( 0x200 + 0x$1 - 0x90000000 )) "$2"
}

# --- lectura -------------------------------------------------------------
if [ "$(hexat 8 6)" != "6d6431726f6d" ]; then   # "md1rom" en la cabecera GFH
  echo "error: no se puede leer $SRC o no contiene una imagen md1rom"
  lineas_estado desconocido desconocido
  echo "veredicto $TECH: DESCONOCIDO - sin lectura de la particion (¿root?)"
  exit 2
fi
SHA=$(rd head -c "$SIZE" "$SRC" | sha256sum | cut -c1-64)

SLOT=$(slot_activo)
[ -n "$SLOT" ] || SLOT='?'

# serie: se compara con la imagen de serie del sistema hasheada en el momento
SERIE=desconocido
if SSHA=$(stock_sha); then
  SSIZE=$(stat -L -c %s "$STOCK")
  if [ "$SSIZE" = "$SIZE" ]; then PSHA=$SHA
  else PSHA=$(rd head -c "$SSIZE" "$SRC" | sha256sum | cut -c1-64); fi
  if [ "$PSHA" = "$SSHA" ]; then SERIE=si; else SERIE=no; fi
fi

case "$SHA" in
  ab524eb28a362d586c25584a814040b8bce4f2ebde5cfbd6286072bc065c05a2) NOMBRE=original ;;
  3939a4d4f759278c577525aac2d9f73bf770bd031a26a44d95169bc0b7ff20ec) NOMBRE=parche-4saltos ;;
  22c1909dbf9f0455c1a93f8a8e0a141245cc9b2d979c44d0c8da75f5a3424896) NOMBRE=parche-5saltos ;;
  c278528b0aec313e9d34d7b1ff425034868dce7f12acb7cddeb004fad0f6199f) NOMBRE=parche+lppe-off ;;
  5fa84ce5800d86fdf1c99a655606d641fe175f48eef2b9f9fb190e8f045aac72) NOMBRE=parche+caps-agnss ;;
  aa0e3633b30552905b67f3df62273be64d25ff7930748c5b18a120478bbf345d) NOMBRE=parche+tst-guard ;;
  bd712241b28f1ffd2dafc75e6d69c2347427c9bbc696e4a60f93fa150e9045e6) NOMBRE=parche+ecid-min ;;
  a6b02c4311790402c9c8f0c2469aa42f47ef9130f744175cefa4f452e1c403d6) NOMBRE=parche+endurecido ;;
  *) NOMBRE=desconocida ;;
esac
[ "$SERIE" = si ] && NOMBRE=original   # aunque el paquete traiga otra version

# --- firma de cada punto: o = original, p = parcheado, x = ni lo uno ni lo otro
es_bc() {  # primer halfword con opcode BC[32] (001010) -> salto a un stub
  h=$1; [ ${#h} -ge 4 ] || return 1
  [ $(( 0x${h#??}${h%"${h#??}"} & 0xfc00 )) -eq $(( 0x2800 )) ] 2>/dev/null
}
sig_bc() {  # sig_bc <VA> <orig>
  b=$(va "$1" 4)
  if [ "$b" = "$2" ]; then echo o; elif es_bc "$(echo "$b" | cut -c1-4)"; then echo p; else echo x; fi
}
sig_eq() {  # sig_eq <VA> <orig> <parcheado>
  b=$(va "$1" 4)
  if [ "$b" = "$2" ]; then echo o; elif [ "$b" = "$3" ]; then echo p; else echo x; fi
}
P0=$(sig_bc 90d0fc24 000a1a4d)
P1=$(sig_bc 90d135a8 c060f701)
P2=$(sig_bc 90d0aa16 c0600c00)
P3=$(sig_bc 90c9e29e 236294ff)
P4=$(sig_bc 90d0ebd8 f0845820)
P5=$(sig_bc 90d15fda e0100412)
P6=$(sig_eq 90d0aba6 04120411 00120011)
P7=$(sig_eq 90d0ce90 e0a8de00 0028de00)
P8=$(sig_eq 90d0d332 e0a8453c ff2945fc)
P9=$(sig_eq 90d0032c 00283efc e0db0000)
ST=$(va 90d0ff6e 4); [ "$ST" = 461e4214 ] && ST=o || ST=p

con=""; sin=""
for n in 0 1 2 3 4 5 6 7 8 9; do
  v=; eval "v=\$P$n"
  case $v in p) con="$con P$n" ;; o) sin="$sin P$n" ;; *) con="$con P$n?" ;; esac
done

# --- metodos ---------------------------------------------------------------
case "$NOMBRE" in parche*) COORD="lat=0 lon=0 alt=0" ;; *) COORD="coordenadas fijas (no identificadas)" ;; esac
if [ "$P0$P1" = pp ]; then
  AGNSS="FALSEA $COORD"; V_GNSS="ACTIVA - A-GNSS contesta siempre locationEstimate fijo ($COORD)"
elif [ "$P0$P1" = oo ]; then
  AGNSS="REAL"; V_GNSS="INACTIVA - A-GNSS contesta con la posicion real del motor GNSS"
else
  AGNSS="PARCIAL P0=$P0 P1=$P1"; V_GNSS="PARCIAL - imagen incoherente, no fiarse"
fi

# falseo: lo que hara el modem con A-GNSS al arrancar de esta imagen
if [ -z "$IMGFILE" ] && [ "$SLOT" != a ] && [ "$SLOT" != "?" ]; then
  FALSEO=desconocido   # arranca de md1img_b, que aqui no se lee
elif [ "$SERIE" = si ] || [ "$P0$P1" = oo ]; then
  FALSEO=desactivado
elif [ "$P0$P1" = pp ]; then
  FALSEO=activo
else
  FALSEO=desconocido
fi

if [ "$P5" = p ]; then
  ECID="MINIMIZA solo celda servidora (PCI/ECGI/EARFCN), sin vecinas ni RSRP/RSRQ/Rx-Tx"
elif [ "$P2$P4" = pp ]; then
  ECID="RECHAZA locationError requestedMethodNotSupported"
elif [ "$P2" = p ]; then
  ECID="RECHAZA sin P4 (imagen de 4 saltos: el README documenta silencio)"
elif [ "$P2" = o ]; then
  ECID="REAL medidas ERRC (RSRP/RSRQ/Rx-Tx de la servidora + vecinas)"
else
  ECID="DESCONOCIDO P2=$P2"
fi
if [ "$P2$P4" = pp ]; then
  OTDOA="RECHAZA locationError requestedMethodNotSupported"
elif [ "$P2" = p ]; then
  OTDOA="RECHAZA sin P4 (imagen de 4 saltos: silencio)"
elif [ "$P2" = o ]; then
  OTDOA="REAL RSTD medidos por EL1"
else
  OTDOA="DESCONOCIDO P2=$P2"
fi

LPPE_AP=$(rd sed -n 's/.*[^_a-z]cp_lppe_enable="\([a-z]*\)".*/\1/p' "$AGPS_CONF" 2>/dev/null | head -n 1)
[ -n "$LPPE_AP" ] || LPPE_AP=desconocido
if [ "$P6" = p ]; then
  EPDU="RECHAZA LPPe desactivado en LPP (no se reenvia nada al AP; AP cp_lppe_enable=$LPPE_AP)"
elif [ "$LPPE_AP" = false ]; then
  EPDU="RECHAZA AP cp_lppe_enable=false (depende de la config. del AP)"
else
  EPDU="REENVIA-AL-AP LPPe/EPDU va al agpsd (AP cp_lppe_enable=$LPPE_AP: WLAN/BT/sensores/DBH)"
fi

NR="NO-IMPLEMENTADO firmware LPP Rel-15: sin NR-ECID/DL-TDOA/DL-AoD/Multi-RTT -> locationError"

if [ "$P7$P8" = pp ]; then
  CAPS="SOLO-AGNSS siempre (P7+P8)"
elif [ "$P7" = p ]; then
  CAPS="AGNSS+ECID (P7: sin OTDOA)"
elif [ "$P3" = p ]; then
  CAPS="SOLO-AGNSS si el AP mando SIM_INFO_REQ (P3); si no, anuncia OTDOA/ECID y luego los rechaza"
else
  CAPS="SEGUN-AP"
fi

if [ "$ST" = o ]; then
  TST="ORIGINAL handler de test intacto"; V_TST="ORIGINAL - sin stubs"
elif [ "$P9" = p ]; then
  TST="PROTEGIDO inject-string DHL a LPP descartado (P9)"; V_TST="PROTEGIDO - un inject DHL a LPP se ignora"
else
  TST="RIESGO un inject-string DHL a LPP salta a stub1 (excepcion del modem)"; V_TST="RIESGO - falta P9 (--tst-guard)"
fi

# --- veredictos por tecnica -------------------------------------------------
V_EM="SIN-EFECTO - ninguna via AT/EM cambia la respuesta LPP de plano de control (EM solo observa)"
case "$ECID|$OTDOA" in
  MINIMIZA*) V_CELL="MINIMIZA - ECID solo da la celda servidora; OTDOA $(echo "$OTDOA" | cut -d' ' -f1); la red conoce la celda igualmente" ;;
  RECHAZA*"|"RECHAZA*) V_CELL="RECHAZA - ECID y OTDOA no se contestan; la red sigue sabiendo la celda servidora (Cell-ID) y su TA" ;;
  REAL*) V_CELL="REAL - el modem entrega medidas reales de celdas (ECID/OTDOA)" ;;
  *) V_CELL="DESCONOCIDO - $ECID / $OTDOA" ;;
esac

echo "fuente: $SRC slot-activo=$SLOT"
[ -z "$IMGFILE" ] && [ "$SLOT" != a ] && [ "$SLOT" != "?" ] && \
  echo "aviso: el telefono arranca del slot $SLOT; md1img_a NO es la imagen en uso"
echo "imagen: $NOMBRE sha256=$SHA"
echo "parches:${con:- ninguno} | originales:${sin:- ninguno}"
lineas_estado "$SERIE" "$FALSEO"

out() { echo "$1: $2"; }
ver() { echo "veredicto $1: $2"; }
estado() { echo "$1" | cut -d' ' -f1; }
rc_de() { case "$(estado "$1")" in ACTIVA|RECHAZA|MINIMIZA|PROTEGIDO) return 0 ;; *) return 1 ;; esac; }

case "$TECH" in
  gnss)   out agnss "$AGNSS"; ver gnss "$V_GNSS"; rc_de "$V_GNSS" ;;
  em)     out agnss "$AGNSS"; ver em "$V_EM"; exit 1 ;;
  cellid) out ecid "$ECID"; out otdoa "$OTDOA"; out nr "$NR"; ver cellid "$V_CELL"; rc_de "$V_CELL" ;;
  ecid)   out ecid "$ECID"; ver ecid "$ECID"; rc_de "$ECID" ;;
  otdoa)  out otdoa "$OTDOA"; ver otdoa "$OTDOA"; rc_de "$OTDOA" ;;
  epdu)   out epdu "$EPDU"; ver epdu "$EPDU"; rc_de "$EPDU" ;;
  nr)     out nr "$NR"; ver nr "$NR"; exit 1 ;;
  caps)   out caps "$CAPS"; ver caps "$CAPS"; exit 0 ;;
  tst)    out tst "$TST"; ver tst "$V_TST"; rc_de "$V_TST" ;;
  all)
    out agnss "$AGNSS"; out ecid "$ECID"; out otdoa "$OTDOA"; out epdu "$EPDU"
    out nr "$NR"; out caps "$CAPS"; out tst "$TST"
    ver gnss "$V_GNSS"; ver ecid "$(estado "$ECID") - $(echo "$ECID" | cut -d' ' -f2-)"
    ver em "$V_EM"; ver cellid "$V_CELL"
    ver epdu "$(estado "$EPDU") - $(echo "$EPDU" | cut -d' ' -f2-)"; ver tst "$V_TST"
    exit 0 ;;
esac
