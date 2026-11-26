//! Posición GNSS para geoposicionar los logs.
//!
//! La fuente es **GeoClue2 del sistema** (D-Bus de sistema), nunca el
//! contenedor android: el cliente se identifica como `furimodem-debug` (el
//! `.desktop` del paquete) y pide precisión exacta. GeoClue sólo avisa cuando
//! la posición cambia, así que quien registra guarda el último fijo y su edad.
//!
//! Lo puro (el fijo, el formato CSV/JSON y la hora UTC) no depende de GTK;
//! el cliente GeoClue sólo existe con la feature `gui` (usa gio).

use crate::netinfo::Json;

/// Un fijo de posición tal como lo da GeoClue.
#[derive(Debug, Clone, PartialEq)]
pub struct Fix {
    /// Hora del fijo según GeoClue (segundos Unix, con fracción).
    pub unix: f64,
    pub lat: f64,
    pub lon: f64,
    pub alt_m: Option<f64>,
    /// Radio de precisión horizontal (m).
    pub accuracy_m: f64,
    pub speed_mps: Option<f64>,
    pub heading_deg: Option<f64>,
    /// `Description` de GeoClue: "Hybris location" = GNSS; otras = Wi-Fi/red.
    pub source: String,
}

/// Un fijo más viejo que esto (s) no se toma como posición actual. Al
/// arrancar, GeoClue repite primero el último fijo conocido (puede ser de
/// hace días); el primer fijo vivo tarda en llegar (de ~50 s a ~3 min en
/// interior, medido) y
/// luego llega uno por segundo.
pub const MAX_AGE_S: f64 = 30.0;

/// Cabecera del log GPS (CSV simple, una línea por fijo).
pub const CSV_HEADER: &str = "hora_utc,lat,lon,alt_m,precision_m,velocidad_mps,rumbo_deg,origen";

fn opt(v: Option<f64>, decimals: usize) -> String {
    v.map(|x| format!("{x:.decimals$}")).unwrap_or_default()
}

impl Fix {
    /// GeoClue usa −DBL_MAX para altitud desconocida y −1 para velocidad y
    /// rumbo desconocidos.
    pub fn from_raw(unix: f64, lat: f64, lon: f64, alt: f64, accuracy: f64,
                    speed: f64, heading: f64, source: &str) -> Self {
        let known = |v: f64| (v.is_finite() && v > -1e300).then_some(v);
        Fix {
            unix,
            lat,
            lon,
            alt_m: known(alt),
            accuracy_m: accuracy,
            speed_mps: known(speed).filter(|v| *v >= 0.0),
            heading_deg: known(heading).filter(|v| *v >= 0.0),
            source: source.to_string(),
        }
    }

    /// Segundos desde el fijo hasta `now` (nunca negativo).
    pub fn age(&self, now: f64) -> f64 {
        (now - self.unix).max(0.0)
    }

    /// ¿Vale como posición actual? (no es un fijo viejo repetido)
    pub fn is_fresh(&self, now: f64) -> bool {
        self.age(now) <= MAX_AGE_S
    }

    /// ¿Es un fijo de satélite? (GeoClue no da el origen de otra forma.)
    pub fn is_gnss(&self) -> bool {
        self.source.to_lowercase().contains("hybris") || self.source.to_lowercase().contains("gnss")
            || self.source.to_lowercase().contains("nmea")
    }

    /// Línea del log GPS (sin salto de línea).
    pub fn csv_line(&self) -> String {
        format!(
            "{},{:.7},{:.7},{},{:.1},{},{},{}",
            iso_utc(self.unix), self.lat, self.lon, opt(self.alt_m, 1), self.accuracy_m,
            opt(self.speed_mps, 2), opt(self.heading_deg, 1),
            self.source.replace([',', '\n', '\r'], " ")
        )
    }

    /// Línea de marca para el log de eventos: `# pos lat,lon ±precisión origen`.
    pub fn event_mark(&self) -> String {
        format!("# pos {:.7},{:.7} ±{:.0} m {}", self.lat, self.lon, self.accuracy_m,
                if self.is_gnss() { "gnss" } else { "red" })
    }

    /// Objeto JSON; `age_s` = segundos desde el fijo hasta la muestra.
    pub fn to_json(&self, age_s: Option<f64>) -> String {
        let mut j = Json::obj();
        j.str("time", Some(&iso_utc(self.unix)));
        j.num("lat", Some(self.lat));
        j.num("lon", Some(self.lon));
        j.num("alt_m", self.alt_m);
        j.num("accuracy_m", Some(self.accuracy_m));
        j.num("speed_mps", self.speed_mps);
        j.num("heading_deg", self.heading_deg);
        j.str("source", Some(&self.source));
        j.num("age_s", age_s.map(|a| (a * 10.0).round() / 10.0));
        j.end()
    }
}

/// Segundos Unix de ahora, con fracción.
pub fn now_unix() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// `2026-10-25T22:45:31.123Z`: los logs van en UTC (sin depender de la zona
/// horaria ni del cambio de hora).
pub fn iso_utc(unix: f64) -> String {
    let ms_total = (unix * 1000.0).round() as i64;
    let secs = ms_total.div_euclid(1000);
    let ms = ms_total.rem_euclid(1000);
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // fecha civil (algoritmo de Howard Hinnant)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}.{ms:03}Z")
}

/// Cliente GeoClue2 (D-Bus de sistema). Al soltarlo para el cliente.
#[cfg(feature = "gui")]
pub mod geoclue {
    use super::Fix;
    use gtk::gio;
    use gtk::glib::{self, prelude::*};

    const BUS: &str = "org.freedesktop.GeoClue2";
    const PROPS: &str = "org.freedesktop.DBus.Properties";
    const CLIENT: &str = "org.freedesktop.GeoClue2.Client";

    pub struct Client {
        conn: gio::DBusConnection,
        path: String,
        sub: Option<gio::SignalSubscriptionId>,
    }

    fn call(conn: &gio::DBusConnection, path: &str, iface: &str, method: &str,
            args: Option<&glib::Variant>) -> Result<glib::Variant, String> {
        conn.call_sync(Some(BUS), path, iface, method, args, None, gio::DBusCallFlags::NONE,
                       10_000, None::<&gio::Cancellable>)
            .map_err(|e| e.message().to_string())
    }

    fn read_fix(conn: &gio::DBusConnection, loc_path: &str) -> Option<Fix> {
        let all = call(conn, loc_path, PROPS, "GetAll",
                       Some(&("org.freedesktop.GeoClue2.Location",).to_variant())).ok()?;
        let dict = glib::VariantDict::new(Some(&all.child_value(0)));
        let d = |k: &str| dict.lookup::<f64>(k).ok().flatten();
        let (ts_s, ts_us) = dict.lookup::<(u64, u64)>("Timestamp").ok().flatten().unwrap_or((0, 0));
        let unix = if ts_s > 0 { ts_s as f64 + ts_us as f64 / 1e6 } else { super::now_unix() };
        Some(Fix::from_raw(
            unix,
            d("Latitude")?,
            d("Longitude")?,
            d("Altitude").unwrap_or(f64::MIN),
            d("Accuracy").unwrap_or(f64::NAN),
            d("Speed").unwrap_or(-1.0),
            d("Heading").unwrap_or(-1.0),
            &dict.lookup::<String>("Description").ok().flatten().unwrap_or_default(),
        ))
    }

    impl Client {
        /// Arranca un cliente con precisión exacta. `on_fix` se llama en el
        /// hilo del bucle de GLib que hace la llamada (el de GTK), una vez
        /// con la posición actual si ya la hay y luego en cada cambio.
        pub fn start(desktop_id: &str, on_fix: impl Fn(Fix) + 'static) -> Result<Client, String> {
            let conn = gio::bus_get_sync(gio::BusType::System, None::<&gio::Cancellable>)
                .map_err(|e| format!("bus de sistema: {}", e.message()))?;
            let v = call(&conn, "/org/freedesktop/GeoClue2/Manager",
                         "org.freedesktop.GeoClue2.Manager", "GetClient", None)?;
            let path = v.child_value(0).str().ok_or("GetClient sin ruta")?.to_string();
            let set = |name: &str, val: glib::Variant| {
                call(&conn, &path, PROPS, "Set", Some(&(CLIENT, name, val).to_variant()))
            };
            set("DesktopId", desktop_id.to_variant())?;
            // 8 = GCLUE_ACCURACY_LEVEL_EXACT
            set("RequestedAccuracyLevel", 8u32.to_variant())?;
            set("TimeThreshold", 1u32.to_variant())?;
            let c2 = conn.clone();
            let sub = conn.signal_subscribe(
                Some(BUS), Some(CLIENT), Some("LocationUpdated"), Some(&path), None,
                gio::DBusSignalFlags::NONE,
                move |_, _, _, _, _, params| {
                    if let Some(new) = params.try_child_value(1).and_then(|p| p.str().map(String::from)) {
                        if let Some(f) = read_fix(&c2, &new) {
                            on_fix(f);
                        }
                    }
                },
            );
            if let Err(e) = call(&conn, &path, CLIENT, "Start", None) {
                conn.signal_unsubscribe(sub);
                return Err(format!("GeoClue no arranca (¿ubicación desactivada o sin permiso?): {e}"));
            }
            Ok(Client { conn, path, sub: Some(sub) })
        }
    }

    impl Drop for Client {
        fn drop(&mut self) {
            if let Some(s) = self.sub.take() {
                self.conn.signal_unsubscribe(s);
            }
            let _ = call(&self.conn, &self.path, CLIENT, "Stop", None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hora_utc() {
        assert_eq!(iso_utc(0.0), "1970-01-01T00:00:00.000Z");
        // 25-oct-2026 22:45:31.123 UTC
        assert_eq!(iso_utc(1792968331.123), "2026-10-25T22:45:31.123Z");
        assert_eq!(iso_utc(951782400.0), "2000-02-29T00:00:00.000Z");
    }

    #[test]
    fn fijo_desde_geoclue() {
        let f = Fix::from_raw(1792968331.0, 40.1234567, -3.7654321, f64::MIN, 1.7, -1.0, -1.0,
                              "Hybris location");
        assert_eq!((f.alt_m, f.speed_mps, f.heading_deg), (None, None, None));
        assert!(f.is_gnss());
        assert!(f.is_fresh(1792968331.0 + MAX_AGE_S));
        assert!(!f.is_fresh(1792968331.0 + MAX_AGE_S + 1.0));
        assert_eq!(f.age(0.0), 0.0);
        assert_eq!(f.csv_line(), "2026-10-25T22:45:31.000Z,40.1234567,-3.7654321,,1.7,,,Hybris location");
        assert_eq!(f.event_mark(), "# pos 40.1234567,-3.7654321 ±2 m gnss");
        let g = Fix::from_raw(1792968331.0, 1.0, 2.0, 82.8, 30.0, 0.25, 30.0, "WiFi, red");
        assert!(!g.is_gnss());
        assert!(g.csv_line().ends_with(",82.8,30.0,0.25,30.0,WiFi  red"), "{}", g.csv_line());
        assert_eq!(
            g.to_json(Some(3.04)),
            r#"{"time":"2026-10-25T22:45:31.000Z","lat":1,"lon":2,"alt_m":82.8,"accuracy_m":30,"speed_mps":0.25,"heading_deg":30,"source":"WiFi, red","age_s":3}"#
        );
    }
}
