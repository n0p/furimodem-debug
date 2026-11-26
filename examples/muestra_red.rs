//! Una muestra del log JSON de señal, por consola: espera hasta N s a un fijo
//! de GeoClue y consulta el estado de la red por oFono. Diagnóstico de lo
//! mismo que escribe «Log JSON de señal» en fmd-gui.
//!
//!   cargo run --release --features gui --example muestra_red -- [segundos]
use furimodem::gnss::{self, geoclue, Fix};
use furimodem::netinfo::{ofono, Json};
use gtk::{gio, glib};
use std::cell::RefCell;
use std::rc::Rc;

fn main() {
    let espera: u32 = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(60);
    let conn = gio::bus_get_sync(gio::BusType::System, None::<&gio::Cancellable>).expect("bus de sistema");
    let red = ofono::modem(&conn).and_then(|m| ofono::sample(&conn, &m).map(|s| (m, s)));

    let fijo: Rc<RefCell<Option<(Fix, f64)>>> = Rc::new(RefCell::new(None));
    let lp = glib::MainLoop::new(None, false);
    let cliente = {
        let fijo = fijo.clone();
        let lp = lp.clone();
        geoclue::Client::start("furimodem-debug", move |f| {
            // el primero suele ser el último fijo conocido (viejo): se espera
            // a uno fresco, pero se guarda por si no llega
            let fresco = f.is_fresh(gnss::now_unix());
            *fijo.borrow_mut() = Some((f, gnss::now_unix()));
            if fresco {
                lp.quit();
            }
        })
    };
    if let Err(e) = &cliente {
        eprintln!("GeoClue: {e}");
    } else {
        let lp2 = lp.clone();
        glib::timeout_add_seconds_local_once(espera, move || lp2.quit());
        lp.run();
    }
    drop(cliente);

    let ahora = gnss::now_unix();
    let mut j = Json::obj();
    j.str("time", Some(&gnss::iso_utc(ahora)));
    match fijo.borrow().as_ref() {
        Some((f, _)) => j.raw("position", &f.to_json(Some(ahora - f.unix))),
        None => j.raw("position", "null"),
    }
    match &red {
        Ok((m, s)) => {
            j.str("modem", Some(m));
            j.raw("network", &s.to_json());
        }
        Err(e) => {
            j.str("network_error", Some(e));
        }
    }
    println!("{}", j.end());
}
