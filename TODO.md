# TODO — FuriModem Debug (fmd-gui / fmd-ids)

## Detectores (IDS)

- [x] **`rf.unexpected_plmn`: afinar la regla y bajar la severidad**
  - Sólo alertar si el PLMN observado es **distinto del home PLMN de la SIM** y
    **distinto del PLMN del IMSI** (`imsi[0..5]`). Si coincide con cualquiera de
    los dos, no es un PLMN inesperado.
  - Bajar la severidad de **alta** a **intermedia** (naranja, no rojo).
  - Añadir test unitario con los tres casos: home PLMN, PLMN del IMSI, PLMN ajeno.

- [x] **Colores del IDS por clave, no por severidad**: la GUI colorea por el
  `severity` del JSON; reglas depuradas (ver `docs/detecciones.md`).
- [x] **Una sola instancia de `fmd-ids`** (26-oct-2026, 0.2.0): dos instancias
  (servicio + lanzada a mano, o el IDS de lppguard) duplicaban cada línea de
  `ids.jsonl`, el sondeo AT y las notificaciones. Ahora `flock` no bloqueante
  en `$XDG_RUNTIME_DIR/modem-ids.lock` (sin él, `/tmp/modem-ids-<uid>.lock`),
  compartido con `lppguard-ids`, con `<nombre> <pid>` dentro; si está cogido,
  `ya hay un IDS en marcha: <nombre> <pid>` y código 75
  (`RestartPreventExitStatus=75` en el servicio). La pestaña IDS dice qué otro
  IDS lo tiene.

## GUI

- [ ] **"Limpiar" borra también la sesión que se está grabando** (`prune(0)`
  con el logger en marcha). Dejar la activa o pedir parar antes.
- [ ] **`scripts/mdlog-tools.sh` está obsoleto**: usa `andromeda`, instala
  `mdl_cli2`/`mdl_hold` (no existen en esta imagen) y `tools` en vez de
  `bins`. Nadie lo llama: arreglar o borrar.

- [x] **Spoof: el botón de técnica llama a un script que no existe**: la
  pestaña se rehízo (lppguard L3).

## Teléfono (fuera del paquete)

- [x] **`mdlog-prune.timer` y `lppd.service` retirados** (25-oct-2026): copia en
  `~/old-fmd-20261025.tar.gz` del teléfono. Queda `furimodem-route.service`,
  que sí hace falta (NetworkManager no pone ruta por defecto por `ccmni1`).
- [x] **`docs/detecciones.md`**: dedupe de RF-02 actualizado.

## Vivo

- [x] **Interruptores «Muy verboso»** (25-oct-2026): medidas de celda
  (encendido por defecto), consultas de configuración repetidas, mantenimiento
  en reposo y driver de log (apagados); encendido = se ve. También
  `fmd-dump --hide`. Ver README.

## lppguard (falseo LPP del módem)

Contexto (25-oct-2026): la imagen parcheada (`furimodem-fw-fun`) contesta a
toda petición A-GNSS con 0,0 y rechaza E-CID/OTDOA. Hechos que mandan:

- La imagen **de serie** la trae el paquete del sistema `krypton-modem-image`
  (`/usr/share/modem-image/modem.img`) y su postinst la reflashea con
  `/usr/libexec/flash-modemimage` en **cada instalación o actualización**, sin
  verificar. Una actualización del sistema desactiva el falseo sin avisar.
- Con el falseo activo, una **llamada de emergencia** también recibiría 0,0 si
  la red pide la posición por LPP. Desactivarlo tiene que ser fácil y estar a
  la vista.
- La partición sólo la lee el bootloader: cualquier cambio de imagen necesita
  reiniciar. El teléfono arranca del slot `a`; `md1img_b` no se toca nunca.

Plan:

- [x] **L1 · Interruptor de falseo con vuelta a la normalidad**
  `/usr/libexec/furimodem-debug/fmd-modem-image`:
  - `stock` desactiva el falseo escribiendo la imagen de serie del sistema;
  - `apply <img>` escribe otra imagen, sólo si es un md1img del mismo tamaño
    y cabecera que la de serie;
  - siempre con lectura de vuelta y verificación, sólo en `md1img_a`, y deja
    una marca de «pendiente de reinicio» en `/run`;
  - polkit con contraseña de administrador (`auth_admin_keep`);
  - probado contra una partición falsa (fichero), nunca contra el teléfono.
- [x] **L2 · Estado sólo lectura empaquetado** (`lppguard-tech.sh`, fuente en
  `furimodem-fw-fun/scripts/`, copia en `pkg/`):
  - reconoce la imagen de serie por su hash calculado en el momento (sin tabla
    fija, vale para futuras versiones del paquete);
  - da `falseo: activo|desactivado|desconocido` y `pendiente-reinicio`;
  - polkit sin contraseña (sólo lee).
- [x] **L3 · Pestaña Spoof nueva** en `fmd-gui`:
  - estado por técnica con las etiquetas corregidas (GNSS es del firmware del
    módem, EM/AT sin efecto, Cell-ID/OTDOA rechazado); desde 0.2.0 sólo GNSS
    y E-CID (L9);
  - interruptor **Falseo LPP** (encendido = activo) con confirmación; desde
    0.2.0 arranca apagado y el estado va en su fila (L8);
  - aviso de emergencias mientras esté activo (quitado en 0.2.0, L8);
  - estado «pendiente de reinicio» y botón de reiniciar (con confirmación);
  - quita la llamada rota a `lxc_sh`.
- [x] **L4 · Documentación**: cómo desactivar el falseo a mano
  (`sudo /usr/libexec/flash-modemimage` + reiniciar), qué pasa al actualizar
  el sistema, y el aviso de emergencias, en los README de los dos repos.
- [ ] **L5 · `lppguard-gui`** (sólo en el teléfono, sin repo, atado al banco
  Amarisoft): retirarlo cuando L3 cubra estado e interruptor; la verificación
  contra un core queda como herramienta de banco de pruebas en `furimodem-fw-fun`.
- [ ] **L6 · Decidir (usuario)**: excepción para emergencias en el firmware
  (no falsear si hay una sesión de emergencia activa); necesita análisis aparte.
- [ ] **L7 · Decidir (usuario)**: qué imagen parcheada usar. El agente de
  firmware recomienda la que junta `--lppe-off` (cierra el reenvío LPPe al AP),
  `--tst-guard` y `--caps-agnss`. Ninguna está probada en red; flashear sólo
  con confirmación expresa.
- [x] **L8 · Convivir con la app lppguard** (26-oct-2026, 0.2.0):
  - interruptor «Falseo LPP» apagado al abrir, sin copiar el estado; el estado
    real en la fila «Imagen del módem» (falseo activo / de serie /
    desconocida), con reinicio pendiente y qué app escribió;
  - al encender o apagar se vuelve a leer y no se escribe si ya está así
    («ya estaba activo»); justo antes de escribir, otra lectura: si cambió la
    imagen, el falseo o el reinicio pendiente desde la confirmación, no se
    escribe;
  - contrato común en `/run/md1img/` (root, 755): `write.lock` (flock no
    bloqueante), `pending` (`<sha256> <app>`) y `stock-sha256`; el estado
    saca `pendiente-de: <app>`;
  - fuera de la app el aviso de llamadas de emergencia (sigue en el README).
- [ ] **L9 · Métodos que la pestaña Spoof no enseña** (sólo salen GNSS y
  E-CID, los comprobados). `lppguard-tech.sh` sigue dando su veredicto; para
  volver a enseñar uno, añadirlo a `LPP_TECHS` en `gui.rs` con su etiqueta:
  - **EM / AT**: no tiene efecto. Ninguna vía AT/EM cambia la respuesta LPP
    de plano de control (EM sólo observa): no hay nada que activar ni que
    enseñar.
  - **Cell-ID / OTDOA**: el rechazo de OTDOA (`requestedMethodNotSupported`)
    sale del análisis del firmware, pero no se ha probado en un banco. Cell-ID
    no se puede ocultar: la red conoce la celda servidora y su TA igualmente.
  - **LPPe / EPDU**: la imagen actual (5 saltos) lo reenvía al AP (agpsd:
    WLAN, BT, sensores); `--lppe-off`, que lo cerraría, no se ha probado.
  - **Guarda de inyección de depuración** (`--tst-guard`, P9): sin probar; con
    la imagen actual un inject-string DHL a LPP provoca una excepción del módem.

## Log geoposicionado (GNSS + señal)

Siguiente paso, cuando esté desplegado lo de lppguard. Todo desde servicios
del teléfono, **nunca desde el contenedor android**:

- **Posición**: GeoClue2 por D-Bus de sistema (gio, sin crates nuevos), con
  `DesktopId=furimodem-debug` y precisión exacta. Probado en el teléfono
  (25-oct-2026): da fijo GNSS (`Description: Hybris location`, ~2 m).
  GeoClue sólo avisa cuando cambia la posición, así que se guarda el último
  fijo y su edad. gnss-share está instalado pero apagado y sin dispositivo.
- **Red**: AT de sólo consulta por oFono (`org.ofono.FuriLabs.AT`):
  - `AT+COPS?` (PLMN, tecnología) y `AT+CEREG?` (estado, TAC, ECI);
  - `AT+ECELL`: servidora + vecinas con PCI, EARFCN, RSRP/RSRQ en 1/4 dB;
  - `AT+CESQ` / `AT+ECSQ`: niveles LTE y NR (EN-DC).
  Sin PLMN ni celdas fijas en el código.

Plan:

- [x] **G1 · Fuente GNSS** (`src/gnss.rs`): cliente GeoClue2 con gio; último
  fijo (lat, lon, alt, precisión, velocidad, rumbo, origen, hora) y su edad.
- [x] **G2 · Muestreo de red** (`src/netinfo.rs`): parsers puros de COPS,
  CEREG, ECELL, CESQ y ECSQ con tests sobre respuestas reales, y una muestra
  completa (servidora, vecinas, niveles LTE/NR).
- [x] **G3 · «Log a archivo»**: tres interruptores persistentes, que arrancan
  y paran con «Logear a archivo»:
  - *Log de eventos*: el `.log` de ahora, más una línea `# pos …` cuando
    cambia el fijo, para geoposicionarlo;
  - *Log GPS*: CSV simple (`hora,lat,lon,alt_m,precision_m,velocidad_mps,rumbo_deg,origen`);
  - *Log JSON de señal*: JSON Lines, una muestra cada N s (5 s por defecto)
    con hora, último fijo y edad, y toda la información de red.
  Mismo nombre base y carpeta para los tres. Ficheros `0600`, porque llevan la
  posición exacta.
- [x] **G4 · Docs**: formatos en el README, con un ejemplo de cada fichero.
- [x] **G5 · Fila GNSS** (26-oct-2026) bajo los interruptores del log:
  - la enciende para calentar el GNSS sin grabar;
  - enseña origen, error en m, fijos/s, edad del último, altitud, velocidad y
    tiempo hasta el primer fijo;
  - comparte una sola conexión GeoClue con el log.
- [ ] **G6 · Decidir (usuario): satélites**. Ningún servicio del sistema los
  da: GeoClue no trata el estado de satélites en su backend hybris, y
  ModemManager sólo da posición. Sólo están en la HAL GNSS de android: la
  consulta `IGnssDebug.getDebugData` por binder (sin robar el callback a
  GeoClue) los daría, pero eso es tocar el lado android.
