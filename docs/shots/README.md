# Capturas de verificación (fmd-gui)

Tomadas **en el teléfono, en la sesión real de Wayland**
(`XDG_RUNTIME_DIR=/run/user/32011 WAYLAND_DISPLAY=wayland-0`) con `FMD_SHOT`,
y con el logger del módem arrancado por la propia app.

| fichero | qué verifica | variables |
|---|---|---|
| `01-vivo.png` | vista viva en modo **Útil**: hora, familia, etiqueta legible, contador de repeticiones `(xN)` y estadística `4209/s · 0.2%` (registros leídos del `.muxz` por segundo · % que llega a la pantalla) | `FMD_TAB=vivo FMD_FOLLOW=1 FMD_SHOT_DELAY=22` |
| `02-detalle.png` | diálogo de detalle abierto por la **ruta real del clic** (`window_to_buffer_coords` → `iter_at_position` → índice de línea → entrada): trace ID, familia, severidad, longitud, offset, repeticiones y **hex crudo** con columna ASCII | `FMD_CLICK=70,200 FMD_SHOT_DETAIL=…` |
| `03-ids.png` | pestaña IDS con el estilo del log: fecha `d/m/a-hh:mm`, título en negrita y color por probabilidad de ataque (rojo = petición de localización LPP, naranja = seguridad/movilidad anómala, gris = `cell_change` y contexto) | `FMD_TAB=ids FMD_ALERTS=~/furimodem-debug/ids-demo.jsonl` |
| `04-debug.png` | pestaña Debug: `Modo debug`, botón `Reset modem`, `Logear a archivo` y contador `fmd-….log · 99.5 KB`, refrescado cada 3 s | `FMD_TAB=debug FMD_LOGTOGGLE=1 FMD_FOLLOW=1` |
| `05-reset.png` | `Reset modem` en curso, con el progreso (pasos 1/6 … 6/6) en la etiqueta de estado | `FMD_RESET=1 FMD_SHOT_DELAY=150` |
| `log-pestana.png` | pestaña **Log → Subir**: fichero de accesos, filas SSH/S3 con sus destinos (`AWS us-east-1`), botones `Subir SSH` / `Subir S3` / `Limpiar` y el listado de `.muxz` del módem con tamaño, fecha y estado | `FMD_TAB=log` |
| `log-subida-ssh.png` | subida por SSH terminada: `prueba-subida.log` marcado `subido SSH`, estado `1 fichero(s) subido(s) por SSH` y detalle de rsync | `FMD_UPLOAD=ssh FMD_UPLOAD_FILES=… FMD_SHOT_DELAY=15` |
| `log-subida-s3.png` | subida a S3 (contra `scripts/s3mock.py`, que **verifica la firma**): objeto `furimodem/2026/10/prueba-s3.log` de 4400 B y `verify head-ok` | `FMD_UPLOAD=s3 …` |
| `log-subida-muxz.png` | subida de un `.muxz` real de 210 MB (md5 igual al origen) | `FMD_UPLOAD=ssh FMD_UPLOAD_FILES=…/MDLog1_*.muxz` |
| `log-tras-limpiar.png` | después de `Limpiar`: sólo se borraron los ficheros con subida correcta; el resto sigue `sin subir` | `FMD_CLEAN=1` |

Notas:

- Tema oscuro respetado: no se define ningún color de fondo; los colores son los
  de familia que ya tenía el log (y `#f7768e`/`#ff9e64`/`#6b7089` para la
  severidad del IDS), sobre las clases de libadwaita.
- `03-ids.png` usa `~/furimodem-debug/ids-demo.jsonl`: las 3 alertas reales que
  había en `ids.jsonl` más entradas de ejemplo con el mismo formato que escribe
  `fmd-ids`, porque el módem no acampó en la celda del banco (PLMN 99910) y no
  hubo LPP real que detectar durante la sesión.
- El reset completo tarda ~2 min en el peor caso (módem escaneando: cada `AT`
  agota su timeout); el módem queda operativo (`AT+CGMI → MTK1`) y el logger
  parado.
- Las capturas de la pestaña Log (`log-*.png`) y `03-ids.png` **no se incluyen
  en el repo público**: muestran la IP/host del laboratorio, rutas del teléfono
  y celdas de red. Se conservan en local para revisión.
