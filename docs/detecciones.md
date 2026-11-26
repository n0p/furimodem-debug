# Detecciones implementadas (catálogo 5G)

Mapeo entre el catálogo (`5g-ids/catalogo-detecciones-5g.md`) y lo que ya hace
`fmd-ids`. Fuente actual: **logd del teléfono + AT (oFono)**. Las de N2/N3/RF
necesitan el componente de red (fase 2).

## Implementadas y probadas

| ID | Regla (`key`) | Fuente | Umbral | Severidad / aviso |
|---|---|---|---|---|
| LP (base) | `lpp.request` | DHL `LPP_LOC_PRECHECK_COMMON_REQUEST_LOCATION_INFORMATION` + logd `agps_open_gps_req` (módem, no emergencia) | 1 por petición (ventana común de 10 s: la misma petición vista por las dos fuentes, o repetida por el truco del nº de transacción, es una sola alerta) | crítica, notifica |
| LP-01 | `lp.frequent` | peticiones `lpp.request` ya deduplicadas | ≥3 en 1 h, como mucho 1 aviso/h | crítica, notifica |
| ID-04 | `sec.auth_fail` | logd/DHL `AUTHENTICATION_FAILURE`, `authentication_failure`, `MAC failure` | 1 cada 10 min | aviso, notifica |
| MV-04 | `mv.downgrade` | AT COPS | de 4G/5G a 3G o 2G (5G→4G no cuenta) | aviso; notifica sólo la bajada a 2G |
| RF-02 | `rf.unexpected_plmn` | AT COPS + SIM (oFono) | PLMN ∉ `FMD_PLMNS`, ≠ PLMN de casa, ≠ PLMN del IMSI y no `registered`; 1/día por PLMN | aviso, notifica |

Quitadas el 25-oct-2026 por ser funcionamiento normal de la red y llenar el
log de ruido: `mv.cell_change` (cada cambio de celda), `mv.plmn_change`
(redundante con RF-02), `mob.rlf` y `mob.ho_fail` (eventos de radio
corrientes), `lpp.msg` y `lpp.peer_req` (cualquier mensaje LPP, incluido el
intercambio de capacidades) y las variantes duplicadas `lpp.gps_open`,
`lpp.net_request`, `sec.auth_fail_nas` y `sec.mac_fail` (una sola clave por
hecho). La GUI colorea por `severity`, no por clave.

Todas las reglas son independientes de la red: no conocen ninguna PLMN,
celda, core ni servidor de localización concretos; RF-02 sólo compara con la
SIM.

Configuración: `FMD_PLMNS="00101,21407"`, lista opcional de PLMN extra de
confianza (vacía por defecto). Además de esas, RF-02 da por esperadas la PLMN de casa (MCC+MNC de `SimManager`) y la
del IMSI (`SubscriberIdentity`: MCC + MNC con la longitud del de casa; si no
se conoce, los prefijos de 5 y 6 dígitos). Del IMSI sólo se guarda el
prefijo, nunca va entero a alertas ni logs. Si oFono no tiene la SIM lista
al arrancar, se vuelve a leer en cada consulta hasta conseguir el PLMN de casa.

## Pruebas hechas

Las de RF-02 se hicieron en el banco de pruebas (core Amarisoft, PLMN 99910),
que sólo sirve para provocar peticiones y cambios de red a voluntad; el IDS
no depende de él.

- **RF-02**: con `FMD_PLMNS=21407`, el IDS alerta `plmn=99910 tac=0001 cell=0001/00000E00`
  (una sola alerta en 70 s; el dedupe era de 600 s y ahora es de 1 día).
- **Sin falso positivo**: con `FMD_PLMNS=99910` y 150 s en la celda del banco → 0 alertas.
- **Red comercial**: en la red de casa de la SIM (21401), 0 alertas RF-02 (antes de
  leer la PLMN de casa daba un falso positivo cada 10 min).
- **Reglas**: `fmd-ids --test` (7 casos: petición por logd, emergencia, app,
  petición por DHL, capacidades LPP, ruido, fallo de autenticación).
- **MV-04 y tabla de reglas**: `cargo test --bin fmd-ids` (bajadas 4G/5G→3G/2G,
  5G→4G y NSA no cuentan; una clave por hecho).
- **RF-02**: `cargo test --bin fmd-ids` (PLMN de casa, del IMSI, ajena, MNC de
  3 cifras, PLMN extra y sin configurar, y parseo de la salida de `busctl`).

## Fase 2 (componente de red, N2/N3)

Requiere capturar NGAP (SCTP 38412), GTP-U (2152) y PFCP (8805) en el core
(o en un span del gNB). Con eso se implementan ID-01..ID-13, RC-01..RC-10,
NA-01..NA-09, UP-01..UP-09, MV-01..MV-06.

Orden propuesto:
1. Disección NGAP/NAS (identidades, causas, SMC) → ID-01..ID-13, NA-08, NA-09.
2. Contadores por UE/celda y máquina de estados → RC-01/03, NA-01..NA-06, XS-01.
3. GTP-U/PFCP: TEID, IP origen, volumetría → UP-04/05/06/07, MV-06.
4. RF: SSB/SIB vs plan, jamming → RF-01/02/03 (necesita SDR o el gNB).
