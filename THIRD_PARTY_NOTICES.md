# Avisos de terceros

## Crates de Rust vendorizados (`vendor/`)

Los crates de crates.io incluidos para compilar sin red conservan su licencia
en cada directorio (`vendor/<crate>/Cargo.toml` y ficheros `LICENSE-*`). En su
mayoría son `MIT OR Apache-2.0`; `debian/copyright` resume ese bloque.

## GTK 4 y libadwaita

La GUI enlaza dinámicamente con GTK 4 y libadwaita (LGPL-2.1-or-later). No se
redistribuyen: se usan las bibliotecas del sistema.

## Filtros del módem (`data/filters/*.bin`)

Son datos binarios del BSP del módem, `Copyright: MediaTek Inc.`,
`License: proprietary`, según se declara en `debian/copyright`. No forman parte
del código propio cubierto por la GPL-3.0.
