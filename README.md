# FuriModem Rust

Port a Rust de la parte caliente de [furimodem-debug](../furimodem-debug) (que queda
como histórico/experimentación). Sin dependencias externas: sólo `std`, binarios
estáticos (~400 KB) para aarch64.

## Qué incluye

| Binario | Sustituye a | Qué hace |
|---|---|---|
| `fmd-ids` | `ids.py` | IDS: lee logd por socket **y** las trazas DHL del módem decodificadas; alerta de peticiones LPP y eventos sospechosos; monitor AT de PLMN/celda |
| `fmd-dump` | `mdlogctl.py` + `l2core.py` | troceado/volcado del log del módem (muxz+snappy+DHL 2.0), captura y estado |
| `fmd-gui` | `ui.py` | GUI GTK4 con 6 pestañas (Debug, Vivo, Filtros, Spoof, IDS, Log) |

La GUI también está portada (`fmd-gui`, gtk4-rs). Se compila con `--features gui`
usando las fuentes vendorizadas en `vendor/` (no hace falta red en el teléfono).

## Rendimiento medido (teléfono, aarch64)

Mismo log de 23 MB (219.907 registros):

| | tiempo | binario |
|---|---|---|
| Python (`mdlogctl.py dump`) | 21.038 ms | — |
| Rust (`fmd-dump dump`) | **796 ms** | 407 KB estático |

**26x más rápido**. El IDS en reposo: **0,0 % CPU, 3,1 MB RSS** (igual que antes,
pero sin intérprete: arranque instantáneo y sin GC).

## Compilar en el teléfono

### GUI (fmd-gui, gtk4-rs)

Requiere cabeceras de GTK4/Adw y un linker C (no vienen de fábrica):

```sh
sudo apt-get install -y --no-install-recommends pkgconf libgtk-4-dev libadwaita-1-dev gcc
cargo build --release --offline --features gui --target aarch64-unknown-linux-gnu
```

Para compilar sin red, vendorizar en el PC y copiar `vendor/`:

```sh
cargo vendor --versioned-dirs vendor     # en el PC (con red)
rsync -a vendor furios@<phone>:~/furimodem-rs/
```

Captura de la propia ventana (para pruebas): `FMD_SHOT=/tmp/gui.png fmd-gui`.

### Daemons (sin gcc ni red)

El teléfono no tiene toolchain C ni headers; se usa Rust estático con musl:

```sh
# en el PC (una vez)
curl -O https://static.rust-lang.org/dist/rust-1.99.0-aarch64-unknown-linux-gnu.tar.xz
curl -O https://static.rust-lang.org/dist/rust-std-1.99.0-aarch64-unknown-linux-musl.tar.xz
scp *.tar.xz furios@<phone>:~/rust-install/

# en el teléfono (una vez)
cd ~/rust-install
tar -xf rust-1.99.0-aarch64-unknown-linux-gnu.tar.xz && (cd rust-1.99.0-*/ && ./install.sh --prefix=$HOME/.rust --without=docs)
tar -xf rust-std-1.99.0-aarch64-unknown-linux-musl.tar.xz && (cd rust-std-1.99.0-*/ && ./install.sh --prefix=$HOME/.rust --without=docs)

# build
export PATH=$HOME/.rust/bin:$PATH
cd ~/furimodem-rs
RUSTFLAGS="-C linker=rust-lld" cargo build --release --offline --target aarch64-unknown-linux-musl
```

### Cruzado para arm64 en el portátil (sin Docker)

`scripts/cross-build.sh` compila `fmd-gui` para el teléfono en el PC con:

- `aarch64-linux-gnu-gcc` (Arch: `sudo pacman -S aarch64-linux-gnu-gcc`) como
  linker, con su glibc;
- un **sysroot con las cabeceras y `.so` del propio teléfono** (gtk4 4.24,
  libadwaita 1.9.2) en `~/.cache/xc/root`, con los `.pc` reprefijados y sin la
  glibc de Debian (la pone el gcc cruzado) — los pasos para crearlo están en
  la cabecera del script;
- `rustc`/`cargo` **oficiales** 1.99.0 + `rust-std` aarch64 en
  `~/.cache/xc/toolchain` (la std de Arch da «compiled by an incompatible
  version of rustc»);

```sh
scripts/cross-build.sh gui     # o sin argumento: los tres binarios
scp target/aarch64-unknown-linux-gnu/release/fmd-gui furios@192.0.2.10:/tmp/
ssh furios@192.0.2.10 'sudo install -m755 /tmp/fmd-gui /usr/bin/fmd-gui'
```

El binario pide como mucho `GLIBC_2.39` (el teléfono tiene 2.41). Con Docker y
`debian:trixie` (CI) el resultado es equivalente.

## Paquete .deb y CI

`debian/` empaqueta los tres binarios, la política polkit
(`/usr/share/polkit-1/actions/io.furios.FuriModem.policy`, acciones `Lxc`,
`ModemStatus` y `ModemImage`) con sus ayudantes en
`/usr/libexec/furimodem-debug/` (`fmd-lxc`, y para el falseo LPP
`lppguard-tech.sh` y `fmd-modem-image`, ver «Falseo LPP» abajo), el servicio
de usuario `furimodem-ids` (`/usr/lib/systemd/user`), el `.desktop` y los
filtros catcher (`/usr/share/furimodem-debug/filters`).
`pkg/install-polkit.sh` instala lo mismo a mano (ayudantes + política).
El paquete se compila **cruzado para arm64** con `dpkg-buildpackage -a arm64`
en `debian:trixie` (multiarch: `libgtk-4-dev:arm64`, `libadwaita-1-dev:arm64`,
`libstd-rust-dev:arm64`; cargo con las fuentes vendorizadas, sin red) y deja el
`.deb` en `dist/`.

El servicio del IDS **no se habilita ni se arranca al instalar**
(`dh_installsystemduser --no-enable`): se controla desde la pestaña **IDS** de
`fmd-gui`, con «IDS activo» (`systemctl --user start|stop`) y «Arrancar al
iniciar sesión» (`systemctl --user enable|disable`, por usuario). Al
actualizar desde 0.1.0 (que lo habilitaba para todos los usuarios en
`/etc/systemd/user`), el `postinst` quita ese enlace global; la instancia que
ya estuviera en marcha sigue hasta cerrar sesión o pararla desde la app.

En local, lo mismo:

```sh
sudo docker run --rm -v "$PWD:/work/src" -w /work/src debian:trixie sh -c '
  dpkg --add-architecture arm64 && apt-get update -qq &&
  apt-get install -y -qq --no-install-recommends dpkg-dev crossbuild-essential-arm64 &&
  apt-get build-dep -y -a arm64 ./ && dpkg-buildpackage -a arm64 -us -uc -b'
# en el teléfono
sudo apt install ./furimodem-debug_*_arm64.deb
```

Los blobs del logger del módem (`emdlogger1_new`, `libmdloggerrecycle.so`,
`libccci_util_sys.so`, del BSP) **no** van en el paquete: se buscan en
`/usr/share/furimodem-debug/bins` y, si no, en `~/furimodem-debug/bins`. Las
rutas de usuario son XDG (`~/.config/furimodem-debug/filters.json`,
`~/.local/share/furimodem-debug/ids.jsonl`, `~/furimodem-debug/logs`).

`pkg/lppguard-tech.sh` es una **copia**: el original es
`furimodem-fw-fun/scripts/lppguard-tech.sh` y se cambia allí. La copia sólo
añade tres líneas `# COPIA:` tras el `#!`; `scripts/test-modem-image.sh`
comprueba que está al día y, si no, dice cómo volver a copiarla:

```sh
FW=../furimodem-fw-fun
{ sed -n 1p $FW/scripts/lppguard-tech.sh; grep '^# COPIA:' pkg/lppguard-tech.sh
  sed 1d $FW/scripts/lppguard-tech.sh; } > pkg/lppguard-tech.sh.new && mv pkg/lppguard-tech.sh.new pkg/lppguard-tech.sh
chmod 755 pkg/lppguard-tech.sh
```

## Instalar y probar

```sh
cp target/aarch64-unknown-linux-musl/release/fmd-{ids,dump} ~/.local/bin/
fmd-ids --test          # 5 casos: LPP real, emergencia, app, mensaje CP, ruido
fmd-ids --self-test     # alerta sintética en /tmp/ids-selftest.jsonl
fmd-dump status
fmd-dump dump ~/l2/MDLog1_xxx.muxz --out l2.txt --cats lpp,auth,handover
fmd-dump dump ~/l2/MDLog1_xxx.muxz --hide config,idle,logger   # grupos «Muy verboso»
```

Servicio (systemd usuario, `pkg/furimodem-ids.service`). Con el `.deb` no hace
falta nada de esto: se arranca desde la pestaña IDS. A mano, la unidad apunta a
`/usr/bin/fmd-ids` (cambia `ExecStart` si lo tienes en `~/.local/bin`):

```sh
install -Dm644 pkg/furimodem-ids.service ~/.config/systemd/user/furimodem-ids.service
systemctl --user daemon-reload && systemctl --user enable --now furimodem-ids.service
journalctl --user -u furimodem-ids -f      # cada alerta sale también por stdout
fmd-ids --once 15                          # prueba: las dos fuentes 15 s y recuento
```

**Un solo IDS a la vez**, sea `fmd-ids` u otro (`lppguard-ids` de lppguard): dos
duplicarían cada alerta, el sondeo AT y las notificaciones. Todos usan el
mismo cerrojo, `$XDG_RUNTIME_DIR/modem-ids.lock` (sin `XDG_RUNTIME_DIR`,
`/tmp/modem-ids-<uid>.lock`): `flock` no bloqueante y, dentro, `<nombre>
<pid>` de quien lo tiene. Si ya está cogido, `fmd-ids` (también con `--once`;
`--test` y `--self-test` no lo miran) dice `ya hay un IDS en marcha: <nombre>
<pid>` y sale con **75**; el servicio lleva `RestartPreventExitStatus=75`, así
que systemd no lo reintenta. La pestaña IDS, con el servicio parado, enseña
qué otro IDS tiene el cerrojo (lo mira en `/proc/locks`, sin cogerlo).

## Falseo LPP: activar y desactivar

Con la imagen parcheada de `furimodem-fw-fun` en `md1img_a`, el módem contesta
a **toda** petición A-GNSS de la red (LPP, plano de control) con lat 0 / lon 0
y rechaza E-CID (OTDOA también, según el análisis del firmware, pero sin
probar en un banco): eso es el «falseo LPP». Es un cambio del firmware del
módem, no del AP, y lo decide la imagen que hay en la partición.

> **Aviso: llamadas de emergencia.** Mientras el falseo esté activo, si en una
> llamada de emergencia la red pide la posición del teléfono por LPP, también
> recibirá **0,0**: los servicios de emergencia no podrán localizarte por esa
> vía (la red sigue sabiendo la celda). Desactívalo antes de cualquier
> situación en la que pueda hacerte falta, y recuerda que el cambio sólo vale
> tras reiniciar.

Dos ayudantes del paquete, en `/usr/libexec/furimodem-debug/`, que la pestaña
Spoof de `fmd-gui` llama por `pkexec`:

| ayudante | qué hace | polkit |
|---|---|---|
| `lppguard-tech.sh all` | **sólo lee** `md1img_a` y la imagen de serie; da el estado y un veredicto por técnica | `io.furios.FuriModem.ModemStatus`: sin contraseña en la sesión activa |
| `fmd-modem-image stock` | **desactiva** el falseo: escribe la imagen de serie del sistema | `io.furios.FuriModem.ModemImage`: contraseña de administrador siempre (`auth_admin_keep`: se recuerda unos minutos) |
| `fmd-modem-image apply <img>` | escribe otra imagen (p. ej. la parcheada), ruta absoluta | ídem |
| `fmd-modem-image --si-es <sha256> stock\|apply <img>` | lo mismo, pero sólo si `md1img_a` sigue teniendo la imagen con ese sha; lo comprueba con el cerrojo común tomado, después de la contraseña. La GUI lo pasa siempre con el sha que se confirmó, así no pisa lo que otra app haya escrito entretanto | ídem |

Estado (`lppguard-tech.sh`), además de las líneas de siempre (ver
`furimodem-fw-fun`, §9):

```
serie: si|no|desconocido                 md1img_a es la imagen de serie del sistema
falseo: activo|desactivado|desconocido   lo que hará A-GNSS al arrancar de md1img_a
pendiente-reinicio: si|no                alguna app ha escrito md1img_a desde el último arranque
pendiente-de: <app>                      (sólo con pendiente-reinicio: si) quién: furimodem-debug, lppguard…
```

La imagen de serie es `/usr/share/modem-image/modem.img`, del paquete del
sistema `krypton-modem-image`; se reconoce por su sha256 calculado en el
momento (no hay hash fijo), con caché en `/run/md1img/stock-sha256` por
tamaño, mtime e inodo. El estado describe **lo que hay en la partición**, es
decir, lo que arrancará; no lo que está corriendo ahora.

**`/run/md1img/`, compartido con otras apps.** Esta app y `lppguard` escriben
la misma partición, así que siguen el mismo contrato en ese directorio (root,
755; `/run` se vacía al arrancar):

| fichero | qué es |
|---|---|
| `write.lock` | `flock` no bloqueante mientras una app lee y escribe md1img_a. Si lo tiene otra: `error: otra app está escribiendo md1img; espera a que acabe`, sin tocar nada. No se borra ni se trunca nunca |
| `pending` | `<sha256> <app>` tras una escritura verificada (aquí la app es `furimodem-debug`); de ahí salen `pendiente-reinicio` y `pendiente-de` |
| `stock-sha256` | la caché del sha256 de la imagen de serie |

`fmd-modem-image` saca líneas `paso: …` mientras trabaja y al final una sola
`ok: …` (sale con 0) o `error: …` (sale con 1). Sólo escribe `md1img_a`, y sólo
si el teléfono arranca del slot `a` (`md1img_b` no se toca nunca); `apply`
sólo acepta un fichero del mismo tamaño y con la misma cabecera md1img que la
imagen de serie; si la partición ya tiene esa imagen no escribe nada. Escribe
con `dd conv=fsync`, vuelve a leer y compara el sha256; si no coincide da
`error:` con cómo restaurar y **no** reintenta ni deshace nada por su cuenta.
Si todo va bien deja `/run/md1img/pending` (`<sha256 nuevo> furimodem-debug`)
y acaba en `ok: … reinicia para aplicar`. Todo eso con `write.lock` cogido.

**Hay que reiniciar después de cualquier cambio**, también para desactivar:
`md1img` sólo la lee el bootloader al arrancar, y hasta entonces el módem
sigue con la imagen anterior (`pendiente-reinicio: si`).

**Las actualizaciones del sistema desactivan el falseo sin avisar.** El
`postinst` de `krypton-modem-image` ejecuta `/usr/libexec/flash-modemimage`
(un `dd` de la imagen de serie a `md1img_a`, sin verificar) en **cada**
instalación o actualización del paquete. Tras el siguiente arranque el módem
vuelve a la imagen de serie y el falseo queda desactivado; para volver a
activarlo hay que hacer otra vez `apply`. Ojo: en ese caso no hay marca de
`pendiente-reinicio` (no la pone `fmd-modem-image`), así que entre la
actualización y el reinicio el estado ya dice `serie: si` aunque el módem siga
corriendo la parcheada.

A mano, sin la app (por ssh o en un terminal del teléfono):

```sh
# desactivar el falseo con la herramienta del sistema (no verifica)
sudo /usr/libexec/flash-modemimage
sudo systemctl reboot

# o con el ayudante del paquete (verifica la escritura)
pkexec /usr/libexec/furimodem-debug/fmd-modem-image stock && sudo systemctl reboot

# comprobar (sólo lee)
sudo /usr/libexec/furimodem-debug/lppguard-tech.sh all | grep -E '^(serie|falseo|pendiente-(reinicio|de)):'
```

Linux no depende de `md1img`: aunque la imagen quedara mal, el teléfono
arranca (sin módem) y se puede volver a escribir la de serie por ssh.

Pruebas (en el PC, contra ficheros que hacen de partición; nunca en el
teléfono): `scripts/test-modem-image.sh` (con `SH=dash`, si está instalado, para probar
con el `/bin/sh` del teléfono). Usa las imágenes de `../furimodem-fw-fun` si
están.

## Spoof: falseo LPP del módem

La imagen parcheada (`furimodem-fw-fun`) contesta a toda petición A-GNSS con
0,0 y rechaza E-CID. La pestaña Spoof enseña qué hay en `md1img_a` y deja
cambiarlo; no escribe nada por su cuenta, sólo llama a los dos ayudantes de
la sección anterior (estado sin contraseña, escritura con contraseña de
administrador; la escritura **nunca** cae a `sudo`). Otra app (`lppguard`)
puede cambiar la misma partición: por eso la pestaña no da nada por sabido y
vuelve a leer antes de escribir.

- **Imagen del módem**: el estado real de `md1img_a`, *falseo activo*, *de
  serie* o *desconocida*, con su nombre y sha256.
- **Interruptor «Falseo LPP»**: arranca **siempre apagado** y no copia el
  estado (para eso está la fila de arriba); es una orden.
  - Encenderlo vuelve a leer el estado. Si ya falsea (p. ej. lo activó
    `lppguard`), no escribe nada, el interruptor se queda encendido y dice
    «ya estaba activo». Si no, propone `~/modem-patched.img` (si no está,
    abre el selector), enseña qué hace esa imagen y lo que hay ahora, y pide
    confirmación.
  - Apagarlo vuelve a leer el estado. Si no falsea, no escribe nada («ya
    estaba desactivado»). Si falsea, o la imagen no se reconoce, pide
    confirmación y escribe la imagen de serie.
  - **Comprobación antes de escribir**: tras confirmar se lee el estado otra
    vez; si la imagen (sha256), el falseo o el reinicio pendiente (y quién lo
    dejó) ya no son los de la confirmación, no se escribe nada, se enseña el
    estado nuevo y se dice qué ha cambiado.
  - Los `paso:` del ayudante salen debajo. Si se cancela, falla o otra app
    está escribiendo (`write.lock`), el interruptor vuelve a donde estaba.
- **Reinicio pendiente**: `md1img` sólo la lee el bootloader. Sale cuando hay
  `/run/md1img/pending`, con la app que escribió (esta, `lppguard`…), y
  «Reiniciar ahora» (con confirmación). Hasta entonces el módem sigue con la
  imagen con la que arrancó.
- **El estado es el de la imagen que arrancará**, no el de la que corre: una
  actualización de `krypton-modem-image` reescribe la de serie y la pestaña
  dirá «de serie» aunque el módem siga falseando hasta reiniciar.
- **Qué hace la imagen**, sólo con los métodos comprobados (verde protege,
  rojo da datos reales, naranja dudoso): GNSS = posición fija 0,0 desde el
  firmware del módem; E-CID = rechazado: el módem contesta «método no
  soportado» (veredicto `ecid`). Con otra imagen, si el script da otra cosa,
  sale su texto tal cual. EM/AT, OTDOA, LPPe/EPDU y la guarda de inyección no
  se enseñan: el motivo de cada uno está en `TODO.md` (lppguard).

El estado se lee al abrir la pestaña, tras cada cambio y con el botón de
refrescar; con la pestaña oculta no se sondea nada. Sin los ayudantes (build
de desarrollo) la pestaña sale en gris y dice qué falta.

## Reglas del IDS (sin falsos positivos por apps)

Dos fuentes, las mismas reglas (`RULES` en `src/bin/ids.rs`; las agujas de una
fuente no aparecen en la otra):

**logd** (`/dev/socket/logdr`, buffer 0; payload `u8 prioridad | tag NUL |
mensaje NUL`, los buffers vienen mezclados y se descarta por tag de ruido —
hwcomposer, AAL, audio…):

- `agps_open_gps_req` **y** `requestor_id=Mediatek Modem` → la red pide ubicación.
  Si lo pidiera una app, el `requestor_id` sería su paquete → no alerta.
- Se excluye `emergency_call=1` (una llamada de emergencia puede abrir GNSS).
- Fallo de autenticación (`authentication_failure`, `MAC failure`).

**Trazas DHL del módem** (`spawn_dhl_monitor`: sigue el `.muxz` más reciente
desde el final, sólo con el modo debug activo). Es la segunda señal LPP: el AP
**no ve** el `requestLocationInformation` (el módem lo termina y sólo pide GPS
al AP si lo necesita), así que cuando reutiliza una sesión GNSS no hay evento
en logd:

- `LPP_LOC_PRECHECK_COMMON_REQUEST_LOCATION_INFORMATION` → petición de
  localización de la red (crítica, notifica).
- `AUTHENTICATION_FAILURE` → el UE rechaza la autenticación de la red.

La petición vista por logd y por DHL es la misma clave (`lpp.request`) con
ventana común de 10 s: una alerta por petición. No alertan los eventos
normales de la red (cambios de celda o de PLMN, RLF, handovers, intercambio
de capacidades LPP). Catálogo completo en `docs/detecciones.md`.

**AT por oFono** (cada 30 s): PLMN, TAC/celda y tecnología. El IDS no sabe
nada de ninguna red concreta: todo se compara con la SIM. `rf.unexpected_plmn`
sólo salta si la PLMN no es la de la SIM (MCC+MNC por `SimManager`), ni la
del IMSI (MCC + MNC de 2 o 3 cifras, según el MNC de la SIM; si no se sabe,
valen los prefijos de 5 y 6), ni está en `FMD_PLMNS` (lista opcional de PLMN
extra de confianza, vacía por defecto), **ni** oFono la da por `registered`
(un OMV sobre la red de otro operador es "registered", no "roaming"); una vez
al día por PLMN, severidad aviso (naranja). `mv.downgrade` avisa de bajadas
de 4G/5G a 3G o 2G (notifica la de 2G). La SIM se vuelve a leer mientras oFono no la tenga lista, y
del IMSI sólo se guarda el prefijo: nunca llega entero a alertas ni logs.

Validado: 150 s sin peticiones → 0 alertas; los casos de `--test` pasan;
`fmd-ids --once 15` con el logger activo examina ~100.000 registros DHL.
Detecciones del catálogo 5G implementadas: ver `docs/detecciones.md`.

## Gestión de logs (pestaña Log)

La pestaña **Log** tiene dos subpestañas: **Subir** (listado de logs, subida y
limpieza) y **Volcar** (el volcado con filtros de siempre).

**Subir** lista los `.muxz` de cada sesión del módem
(`/android/data/mdlog/debuglogger/mdlog1/*/`) y los ficheros de
`~/furimodem-debug/logs`, con tamaño y fecha, y si ya se subieron (y por qué
vía). Por fila: casilla de selección, `SSH`, `S3` y la papelera (que sólo se
habilita cuando el fichero tiene una subida correcta). Arriba: `Refrescar`,
`Subir SSH`, `Subir S3` y `Limpiar` (los seleccionados; si no hay ninguno,
todos). Debajo, barra de progreso (porcentaje real de `rsync`/`s3put.py`) y el
detalle de la última operación.

### `~/.mtk-debug-log-pass`

Un INI mínimo (sección, `clave = valor`, `#` para comentarios), **chmod 600**
porque lleva credenciales. Si no existe, la app lo crea con esta plantilla
comentada; después no lo reescribe nunca (lo que se edite a mano se queda):

```ini
[ssh]
host = 192.0.2.10
user = furios
port = 22
path = /home/furios/furimodem-logs      # se crea con mkdir -p antes de copiar
key = ~/.ssh/id_ed25519                 # vacío = ssh-agent / ~/.ssh
options = -o BatchMode=yes -o StrictHostKeyChecking=accept-new

[s3]
endpoint =                              # vacío = AWS (https://s3.<region>.amazonaws.com)
region = us-east-1
bucket = mtk-modem-logs
access_key = ...
secret_key = ...
prefix = furimodem                     # destino: <prefix>/<año>/<mes>/<fichero>
path_style = auto                      # auto | true (path) | false (virtual-host)
multipart_mb = 32                      # a partir de aquí, multipart
```

`endpoint` vacío = AWS. Para otro proveedor S3 hay que ponerlo
(`https://s3.eu-central-003.backblazeb2.com`, `https://s3.wasabisys.com`,
`https://minio.local:9000`…); `path_style = auto` usa virtual-host en AWS y
path-style en cualquier otro endpoint.

**Si la subida a S3 falla**, el mensaje que se ve en el detalle es el del
servicio, y ya dice qué arreglar:

| mensaje | qué hacer |
|---|---|
| `InvalidAccessKeyId` | las claves no son de AWS: rellena `endpoint` (y `region`) del proveedor |
| `SignatureDoesNotMatch` | revisa `secret_key` (y que `region` sea la del bucket) |
| `AuthorizationHeaderMalformed … Region=xx` | la app reintenta sola con esa región y la deja en el mensaje |
| `NoSuchBucket` | revisa `bucket` o el `endpoint` |
| `no encuentro s3put.py` | instala el `.deb` (va en `/usr/libexec/furimodem-debug/`) o copia `scripts/s3put.py` a `~/furimodem-debug/tools/` |

### Subida por SSH

`rsync -a --partial --info=progress2 -e "ssh -p … -i …"` y, si rsync no está
o falla, `scp`. Antes hace `ssh … mkdir -p <path>`. El botón **Probar** de la
fila SSH ejecuta ese `mkdir` y dice `SSH OK` o el error de ssh.

### Subida a S3 (`scripts/s3put.py`)

El teléfono no tiene `curl`, `aws-cli` ni `s3cmd`: `scripts/s3put.py` es
**Python de stdlib pura** (http.client/ssl/hashlib/hmac) con **SigV4
implementado a mano**. La app lo invoca con la ruta del fichero y el prefijo;
el `.deb` lo instala en `/usr/libexec/furimodem-debug/s3put.py` (también se
busca en `~/furimodem-debug/tools/` y en `$FMD_S3_HELPER`).

```sh
# a mano (mismo que hace la app)
python3 scripts/s3put.py --file ~/furimodem-debug/logs/x.log            # sube + HEAD
python3 scripts/s3put.py --check        # valida credenciales/bucket (ListObjectsV2)
python3 scripts/s3put.py --list         # lista el prefijo
python3 scripts/s3put.py --head furimodem/2026/10/x.log
```

Salida en `clave=valor` (`ok key bytes etag mode verify url region`), progreso
en stderr como `progress NN`. Tras el PUT hace **HEAD** y comprueba que el
tamaño remoto es el del fichero (`verify=head-ok`); un fichero mayor que
`multipart_mb` va en multipart (`mode=multipart(N)`, partes de 8 MiB, aborta
el multipart si falla una parte).

Sin proveedor a mano se puede probar todo contra un S3 falso que **verifica la
firma** (`scripts/s3mock.py`, sólo pruebas):

```sh
python3 scripts/s3mock.py --port 9000 --bucket mtk-modem-logs \
    --access-key K --secret-key S &
# [s3] endpoint = http://127.0.0.1:9000
python3 scripts/s3put.py --config ~/.mtk-debug-log-pass --file x.log
```

### Limpiar en local

Cada subida correcta se apunta en
`~/.local/share/furimodem-debug/uploads.tsv` (TSV: `ruta, método, epoch,
destino, bytes, mtime`). Un fichero **sólo** se puede borrar si tiene una
subida registrada **posterior a su mtime**: si el log creció o se tocó después
de subirlo, cuenta como no subido y la papelera sigue deshabilitada (y
`Limpiar` no lo incluye). Al borrar se quita su entrada del índice y, si era la
última de una sesión del módem, también el directorio vacío. Nunca se toca
nada del destino: se borra sólo la copia del teléfono.

Vaciarlo a mano es seguro (sólo pierde la marca de «ya subido»):

```sh
rm ~/.local/share/furimodem-debug/uploads.tsv
```

## Log render (GUI)

Cada registro se decodifica con `01 f8 f9 | u32 trace_id` y se busca en
`src/trace_db.bin` (60.645 trazas, 318 módulos, tabla generada por
`scripts/gen_trace_db.py`):

    [ESM ] 0x13C00131 ESM_CMN_TRACE_DEQUEUE_DATA

- Color por familia: EMM/NAS azul, ESM cian, RRC morado, NRRC violeta,
  LPP ámbar, SIM verde, CS turquesa, PHY atenuado.
- **Rojo + negrita** si el nombre/texto indica error (FAIL/REJECT/TIMEOUT/RLF...).
- **Negrita** en eventos relevantes (ATTACH, AUTH, HANDOVER, LPP, PDN...).
- `--features tracedb` incluye la tabla (sólo la GUI; los daemons siguen
  siendo binarios pequeños).

Variables de diagnóstico: `FMD_TAB`, `FMD_OPEN=<muxz>` (volcar al arrancar),
`FMD_SHOT` / `FMD_SHOT_DELAY`, y para la subida de logs sin tocar la pantalla
`FMD_UPLOAD=ssh|s3` (sube al arrancar), `FMD_UPLOAD_FILES=<ruta:ruta>`
(por defecto, todos los listados) y `FMD_CLEAN=1` (limpieza sin diálogo).

### NAS y NGAP

- NAS: son trazas EMM/ESM/NAS del módem (`0x1460..0x1680`, `0x13C0`,
  `0x1700`). El filtro sólo-LPP (slot 235) las oculta; con el
  `module_filter` completo salen ~9.000 trazas EMM/ESM por minuto
  (~800 KB/s). Los PDUs NAS en sí van en primitivas: falta decodificar
  la cabecera de primitiva y el `MSG_ID_*`.
- NGAP no pasa por el módem: es la interfaz gNB↔AMF (SCTP/38412). Se
  captura en el gNB (p.ej. `tcpdump -i any sctp port 38412 -w ngap.pcap`)
  y se disecciona con Wireshark/tshark.

### Filtro del módem: estado

El `module_filter` (sólo LPP) **no se aplica** aunque `emdlogger1` responda
`passFilter: filter successfully sent`: con el filtro original `Moderate`
también se miden 3-7 MB/s. El módem acepta el fichero pero sigue volcando todo,
así que a día de hoy el caudal no se puede limitar desde el filtro.

Mitigaciones activas:
- La vista en vivo filtra por familia en cliente (y descarta ruido de sleep).
- Al activar el modo debug (y en Reset) la GUI borra las sesiones `MDLog1_*`
  viejas y deja las 2 últimas (`mdlog::prune`). El antiguo
  `~/bin/mdlog-prune.sh` + `mdlog-prune.timer` apuntaba al contenedor
  `andromeda` y no borraba nada; sobra.
- El límite duro del logger es 2000 MB (compilado en `MDLOGGER_CLEAR_LOG`).

## Filtros de Vivo (barra lateral)

El botón de lista de la barra de Vivo abre una `AdwOverlaySplitView` (en
pantalla estrecha se superpone al log en vez de robar ancho) con, de arriba
abajo:

- **Mostrar → Todo**: interruptor maestro de las categorías (se sincroniza solo).
- **Muy verboso**: un interruptor por grupo de trazas muy frecuentes,
  **encendido = se ve, apagado = oculto** como el resto de filtros. **Por
  defecto sólo las medidas de celda** (`verbose_group()` en `src/lib.rs`, por
  nombre de traza; lo de la familia LPP nunca se oculta):
  - *Medidas de celda* (encendido): L1 de servidora y vecinas, filtrado y
    eventos de medida. Mandan sobre el tipo PHY: se ven aunque PHY esté apagado.
  - *Consultas de configuración repetidas* (apagado): perfil SBP del operador,
    mapeo EARFCN→banda, capacidades, getters `*_GET_*`. Apagado sólo quita las
    **repeticiones**: cada clave se ve la primera vez y cada vez que cambia de
    valor (`RepeatTracker`).
  - *Mantenimiento en reposo* (apagado): reselección (`MOB_`, `CSCE_`), paging
    (`ERRC_LCEL_`), búsqueda en segundo plano, sueño del DSP y coexistencia (IDC).
  - *Driver de log* (apagado): aserciones `LS_ASSERT` del secuenciador al
    volver del sueño, puerto `DHL_`, carga de filtros (`ICD_`).

  En una captura en reposo de 20 s (46.723 registros) los grupos pesan:
  configuración 53 % (52 % son repeticiones), medidas 22 %, reposo 19 %,
  driver 3 %. Con los valores por defecto se quita en torno al 74 %.
  `cargo run --example verboso -- <muxz>` da el reparto de cualquier captura.
- **Categorías semánticas** en jerarquía (`FILTER_TREE`): Localización /
  privacidad (LPP, autenticación), Movilidad (handover, registro, 5G NR), Radio
  (RRC, PHY, errores) y **Sin clasificar** (la mayoría de las trazas). Las
  categorías se calculan **una vez por trace id** sobre el nombre (caché en el
  tailer, sin regex por registro); sin id, sobre el texto.
- **Tipos**: la familia que da el trace id (EMM, RRC, LPP, PHY…). Errores y LPP
  se ven siempre.
- **Módulos del log** (`MOD_*`, con nombre amigable, contador y buscador): se
  llena con lo que va apareciendo.

Arriba, un **buscador** (subcadena sobre nombre + argumentos). Cualquier cambio
—chip, tipo, módulo, buscador, preset— **reconstruye la vista desde el
historial** (`HISTORY_ROWS` = 6.000 últimas trazas que pasaron el nivel), con
el mismo colapso de repeticiones: no hace falta esperar a que lleguen líneas
nuevas ni releer el `.muxz`. La pestaña **Filtros** tiene los mismos
interruptores de pantalla (en sincronía), los de **Archivo** (qué entra en el
volcado de la pestaña Log) y dos presets. Módulos apagados, `Sin clasificar` y
el nivel y los interruptores **Muy verboso** se persisten en `~/.config/furimodem-debug/filters.json`.

Con Vivo fuera de la vista el tailer **se para** (no decodifica miles de
registros/s para nadie: batería) salvo que «Logear a archivo» esté activo; al
volver, el salto de >2 MB lo pone al día.

Si llegan más líneas de las que la vista puede pintar (más de 400 por tick de
200 ms) se tira lo más viejo y se inserta `-- N líneas omitidas --`; si el
tailer va más de 2 MB por detrás del fichero salta al final (`N saltos` en la
etiqueta de la barra). La vista manda: el canal no crece sin límite.

## Verbosidad: qué se filtra por defecto y por qué

Medido sobre una captura real (`MDLog1_2026_1022_173409`, 12 min, 195 MB, preset
"Moderado" del módem, módem **buscando red** — el peor caso de ruido):

| vista | registros | líneas (tras colapsar repeticiones) |
|---|---|---|
| crudo | 3.469.143 | 3.469.143 |
| **Útil** (por defecto) | 10.111 | **4.902** (99,7 % de registros descartado) |
| Todo (botón `Todo`) | 399.539 | 352.433 |

El colapso de repeticiones consecutivas idénticas quita otro **21,4 %** de las
líneas del crudo (334.265 rachas, 743.812 líneas ahorradas).

### Dos niveles

`Útil` es el filtro semántico (`is_useful()` en `src/lib.rs`); `Todo` es el
botón de la barra del log y **el valor por defecto** (como en la versión
Python: con `Útil` la vista arrancaba casi vacía). Ambos respetan la barra
lateral de filtros y el ruido de sueño/encendido (`is_noise`: `OSTD_*`,
`SLEEP/WAKEUP`, `LPM_`, `SUSPEND`...). Cambiar de nivel vacía la vista y el
historial (el historial es de lo que pasa el nivel).

`Útil` deja pasar:

- **todo LPP** (es el motivo de la app);
- **eventos con nombre propio**: `ATTACH`, `REGISTRATION`, `AUTH`,
  `SECURITY_MODE`, `PDN`, `BEARER`, `RRC_SETUP/RELEASE/CONN`, `RECONFIG`,
  `HANDOVER`, `SIB1`, `MIB`, `CELL_CHANGE`, `SERV_CELL`, `OUT_OF_SERVICE`,
  `CAMP`, `DETACH`, `PLMN_CHANGE`;
- **errores y avisos** que no vengan de una máquina de estados interna.

`Útil` descarta (y `Todo` sí muestra, salvo los grupos **Muy verboso**
apagados; `Todo` sólo quita siempre los volcados sin argumentos,
`is_heartbeat()`):

- **`is_chatter()`**: lecturas de configuración SBP, medidas L1
  (`GP1..GP4_MEAS`, `PUBLIC_MEAS`, `MRS_EAS`, `ICD_`, `DSP_SLEEP`, `LS_EMI`) y
  volcados de estado **sin argumentos** (`*_STATUS`, `*_INFO`, `*_DEBUG`,
  `*_CALC_*`, `*_PARAM_1`, `TRACE_*_ENABLED/_OPTION/SUPPORT_INFO`);
- **`is_plumbing()`**: trazas paso a paso de las máquinas internas (`MOB_`,
  `MRM_`, `IMMC_`, `CJDG_`, `LCEL_`, `PLMN_SEL_`, `SYS_`, `L4C_`...). Son el
  90 % del volumen y ninguna explica *qué* pasó: sólo *por dónde pasó el código*.

Motivo de fondo: en este firmware la mayoría de las trazas **no llevan
argumentos** (el payload es binario y `printable_runs()` no saca texto de él),
así que un registro sin argumentos sólo dice "esta función se ejecutó". Eso es
lo que se filtra: no el nombre, la ausencia de información. Los argumentos y el
hex completo están en el diálogo de detalle (clic en la línea).

### Nombres legibles

`FRIENDLY` en `src/lib.rs` traduce las trazas frecuentes y crípticas
(`MOB_COM_RESEL_CALC_SRXLEV` → `Reselección: S RxLev calculado`,
`MRS_EAS_EARFCN_BAND_MAPPING` → `Bandas: mapeo EARFCN→banda`, etc.). El nombre
original sigue estando en el diálogo de detalle.

### Qué es `SBP data` (y si se emite una traza por cada dato)

**SBP = *Single Binary Platform*** (así definido en las cabeceras del
firmware). Es el mecanismo de MTK para que **un solo binario de módem** sirva a
todos los operadores: una tabla NVRAM por SIM (`modem_sbp_data_config`) con un
valor por *feature*, que se consulta en caliente.

`INFO_SBP_DATA` lo emite `sbp_query_md_feature_data_by_ps()`, y **sí: hay una
traza por cada consulta de dato** que cambia de *feature* respecto a la anterior
de esa SIM (`if (latest_queried_sbp[ps_id] != feature) { MD_TRC_INFO_SBP_DATA(...) }`).
No es "cada dato enviado por el usuario": es **cada lectura de la tabla de
configuración**. `INFO_SBP_FEATURE` es lo mismo para las *features*.

En la captura de 12 min: `INFO_SBP_FEATURE` 944.931 registros y
`INFO_SBP_DATA` 123.301 → **1.068.232 de 3.469.143 registros (30,8 %)**. Cero
información de radio: son (`ps_id`, `feature`, `result`), 8 bytes que además no
se imprimen como texto. Por eso SBP se filtra siempre (también en `Todo`).

### Repeticiones consecutivas → `(xN)`

Si la misma traza (nombre + argumentos) se repite seguida, se muestra una sola
línea y el contador se incrementa en caliente: `18:16 RRC  Reselección: criterio
S evaluado (x34)`. El contador forma parte de la línea y se actualiza sin
reinsertar.

## Estabilidad del modo debug y `Reset modem`

El cuelgue del módem venía de matar `emdlogger1_new` con `SIGKILL` mientras
tenía abierto `/dev/ccci_ccb_dhl`: el canal CCB queda *inited* con un lector
muerto y el módem deja de contestar a los `AT` (aunque siga arrancado).

Ahora la parada (`logger_stop()`) es siempre:

1. `stop` por el socket de control del logger (`@com.mediatek.mdlogger.socket1`,
   abstracto y visible desde el host: `src/mdlog.rs`) — el propio logger cierra
   el `.muxz` (la respuesta es `stop,1` y el fichero pasa de `.muxz.tmp` a
   `.muxz`);
2. `SIGTERM` a `emdlogger1_new` (con esperas);
3. `SIGKILL` **sólo** si sigue vivo, ya con el canal cerrado.

El arranque es el espejo: lanzar `emdlogger1_new` en el contenedor,
`set_storage_path,/data/mdlog` y `start,20` por el mismo socket. El logger graba
hasta el `stop` aunque se cierre el socket, así que no hay ningún proceso
«sujeta-sesión» (`mdl_hold`) ni cliente dentro de Android (`mdl_cli2`,
`capture.sh`): nada de eso existe en esta imagen.

Espacio: al arrancar el modo debug se borran las sesiones `MDLog1_*` salvo
las 2 más recientes (`mdlog::prune`; el teléfono llegó al 99 % con 2 GB en 18
sesiones). La fila **Logs del módem** de Debug muestra el tamaño total y su
botón **Limpiar** las borra todas.

El botón **`Reset modem (CFUN 0/1)`** hace: parada limpia → `AT+CFUN=0`
→ 6 s → `AT+CFUN=1` → 20 s → si no se ha registrado (CEREG stat 1 en casa o 5
en roaming), `AT+COPS=0` (selección automática) → comprueba `AT+CGMI` y
`CEREG` → reanuda el logger si el modo debug estaba activo. No fuerza ninguna
PLMN, así que vale para cualquier red. El progreso va saliendo en la etiqueta
de estado (1/5 … 5/5).

Los binarios del módem (`emdlogger1_new`, `libmdloggerrecycle.so`,
`libccci_util_sys.so`) viven en `~/furimodem-debug/bins` del **host**:
`/data/local/tmp` del contenedor se vacía en cada reinicio y la app los
reinstala sola al arrancar (`ensure_device_env()`), junto con los nodos CCCI.

**`Capturar 30 s a archivo`** (`mdlog::capture`, también `fmd-dump capture
--secs N`): si el modo debug ya está grabando no se toca y al acabar se copia el
`.muxz` actual; si no, se arranca un logger temporal y se para al terminar. Deja
en `~/l2/` el `.muxz` y un `.txt` decodificado (`familia nombre texto`).

## Diálogo de detalle (clic en una línea)

Es un `AdwDialog`: en el teléfono sale como hoja inferior, en pantalla ancha
como diálogo flotante, con el botón de cerrar en la cabecera. Se abre al
**soltar** (no al tocar): un arrastre para hacer scroll no lo dispara.

Muestra: nombre completo, trace ID (`0x…`), familia, severidad, descripción,
hora, longitud, offset, repeticiones, texto extraído y **hex crudo** del payload
(hasta 1 KB, 16 bytes por fila con columna ASCII). El payload se guarda en
`Record.payload` al trocear el DHL.

## IDS con el mismo estilo que el log en vivo

`~/…/ids.jsonl` se pinta como el log: fecha corta `d/m/a-hh:mm`, **título en
negrita** y color según el `severity` que escribe el IDS:

| color | eventos |
|---|---|
| rojo `#f7768e` | `critical`: `lpp.request`, `lp.frequent` |
| naranja `#ff9e64` | `warning`: `sec.auth_fail`, `mv.downgrade`, `rf.unexpected_plmn` |
| gris `#6b7089` | `info` y cualquier otra |

El detalle va en color normal y con salto de línea.

## `Logear a archivo`: eventos, GPS y JSON de señal

Toggle independiente del modo debug. Debajo hay tres interruptores (los tres
encendidos por defecto) y el intervalo del JSON; todos arrancan y paran con
«Logear a archivo» y no se pueden cambiar mientras escribe. Los ficheros
comparten nombre base, `~/furimodem-debug/logs/fmd-AAAAMMDD-HHMMSS`, y se
crean con permisos `0600` porque llevan la posición exacta.

- **Log de eventos** (`.log`): lo que pasa los filtros de Vivo,

      hh:mm:ss FAMILIA nombre_de_la_traza            argumentos

  más una marca de posición al primer fijo, al moverse más que la precisión
  (y al menos 25 m) o cada 60 s:

      # pos 40.1234567,-3.7654321 ±4 m gnss 2026-10-25T23:00:21.000Z

- **Log GPS** (`.gps.csv`): un fijo por línea, hora en UTC.

      hora_utc,lat,lon,alt_m,precision_m,velocidad_mps,rumbo_deg,origen
      2026-10-25T23:00:21.000Z,40.1234567,-3.7654321,82.8,3.8,0.26,348.0,Hybris location

- **Log JSON de señal** (`.signal.jsonl`): una línea JSON cada N s
  (5 por defecto) con la hora, el último fijo y su edad, y el estado de la red:

      {"time":"2026-10-25T22:57:51.785Z",
       "position":{"time":"…","lat":…,"lon":…,"alt_m":82.8,"accuracy_m":3.8,
                   "speed_mps":0.26,"heading_deg":348,"source":"Hybris location","age_s":0.8},
       "network":{"plmn":"21401","act":13,"reg_stat":1,"tac":3330,"eci":258733001,
                  "enb_id":1010675,"cell_id":201,
                  "serving":{"act":7,"pci":443,"earfcn":1501,"rsrp_dbm":-113,"rsrq_db":-16.5,
                             "eci":258733001,"tac":3330,"mcc":214,"mnc":1,"ext":[8,null,1]},
                  "neighbours":[{"act":7,"pci":273,"earfcn":9360,"rsrp_dbm":-91,"rsrq_db":-14.5,"ext":[18,null,null]}],
                  "signal":{"lte_rsrp_dbm":-113,"lte_rsrq_db":-16.5,"nr_ss_rsrp_dbm":-116,
                            "nr_ss_rsrq_db":-11,"nr_ss_sinr_db":13.5},
                  "ecsq_raw":[[…],[…]]}}

  (En el fichero va todo en una línea.) `position` es `null` hasta el primer
  fijo; si oFono no contesta, en vez de `network` va `network_error`.

De dónde sale cada cosa (sólo servicios del teléfono, **nunca el
contenedor android**):

- **Posición**: GeoClue2 del sistema (`DesktopId=furimodem-debug`,
  precisión exacta; en este teléfono el origen GNSS es «Hybris location»).
  GeoClue repite primero el último fijo conocido, que puede ser de hace días:
  los fijos de más de 30 s no entran en el GPS ni en las marcas, y en el JSON
  van con su `age_s`. El primer fijo vivo tarda de 1 a 3 min (medido en
  interior); luego llega
  uno por segundo.
- **Red**: AT de sólo consulta por oFono (`org.ofono.FuriLabs.AT`, el módem se
  busca con `org.ofono.Manager`): `AT+COPS?`, `AT+CEREG?`, `AT+ECELL`
  (servidora + vecinas: PCI, EARFCN, RSRP/RSRQ en 1/4 de dB; las vecinas no
  traen identidad global), `AT+CESQ` (niveles LTE y NR por 27.007/38.133) y
  `AT+ECSQ` (crudo, formato MediaTek sin documentar). Si `AT+ECELL` sale vacío
  dos veces seguidas se manda `AT+ECELLMEAS=1` y al parar `AT+ECELLMEAS=0`.
  Cada muestra son cinco AT, que también salen en el log del módem.

Debajo del toggle, mientras escribe: los ficheros, el tamaño del log de
eventos, las líneas del GPS y las muestras JSON.

Debajo de los interruptores, la fila **GNSS** enciende el GNSS sin grabar,
para calentarlo antes (el primer fijo tarda de 1 a 3 min), y enseña la
calidad del fijo cada segundo: origen (GNSS o red), error horizontal en
metros, fijos por segundo, edad del último, altitud, velocidad y lo que tardó
el primer fijo. Mientras busca, cuánto lleva y el último fijo conocido (viejo).
El log y esta fila comparten una sola conexión con GeoClue (GeoClue da el mismo
cliente a todo el proceso): el GNSS se apaga cuando no lo usa ninguno.
**Satélites: no disponibles.** GeoClue no los expone (su backend hybris no
trata el estado de satélites) y ModemManager sólo da posición; están en la
HAL GNSS de android, que no se usa.
`cargo run --example muestra_red` saca una muestra JSON por consola.

## Variables de diagnóstico (GUI)

| variable | efecto |
|---|---|
| `FMD_TAB` | pestaña inicial: `debug`(0), `vivo`, `filtros`, `spoof`, `ids`, `log` |
| `FMD_FOLLOW=0` | arranca con "Seguir" **desactivado** (por defecto está activo, y se activa al encender el modo debug) |
| `FMD_LEVEL=0\|1` | fuerza nivel `Útil`/`Todo` |
| `FMD_OPEN=<muxz>` | vuelca un fichero al arrancar |
| `FMD_ALERTS=<jsonl>` | fichero de alertas alternativo para la pestaña IDS |
| `FMD_START=1` / `FMD_STOP_AFTER=<s>` / `FMD_RESET=1` | arranca/para/resetea sin tocar la pantalla (pruebas) |
| `FMD_LOGTOGGLE=1` | arranca con "Logear a archivo" activo |
| `FMD_SHOT=<png>` + `FMD_SHOT_DELAY` | captura de la ventana |
| `FMD_SIDEBAR=1` | abre la barra de filtros de Vivo (para capturarla) |
| `FMD_GNSS=1` | enciende la fila GNSS al arrancar (calentamiento, para capturar su estado) |
| `FMD_HELPERS=<dir>` | Spoof: usa los ayudantes de esa carpeta, sin pkexec y como el usuario (pruebas con ayudantes falsos); «Reiniciar» llama a `<dir>/reboot` |
| `FMD_SPOOF=on\|off\|reboot` | Spoof: lo mismo que tocar el interruptor o el botón, tras el primer estado (`off` con el interruptor apagado lanza la misma orden que apagarlo) |
| `FMD_SPOOF_OK=1` | Spoof: confirma solo los diálogos; **sólo** junto con `FMD_HELPERS` |
| `FMD_DETAIL=<n>` + `FMD_SHOT_DETAIL=<png>` | abre el detalle de la línea n y lo captura |

## Licencia

El código propio se distribuye bajo **GPL-3.0-only** (ver `LICENSE`).
Los crates vendorizados, GTK/libadwaita y los filtros del módem tienen sus
propios avisos y licencias en `THIRD_PARTY_NOTICES.md` y `debian/copyright`.
