//! API di rete uniforme; ogni backend implementa lo stesso set di funzioni.
//!
//! Funzioni esposte da ogni backend:
//! - `PLATFORM`, `METRICS_SUPPORTED`, `PLATFORM_NOTES`
//! - `snapshot()` → interfacce + rotte in una sola lettura
//! - `preview_add_command(&req)` / `preview_delete_command(&route)`
//! - `add_routes(&[req])` (una sola elevazione per più rotte), `delete_route(&route)`
//! - `set_interface_metric(&iface, metric)`

use crate::model::{format_ipv4, mask_from_prefix, parse_ipv4, IfaceInfo, RouteInfo};

/// Risultato di una lettura completa.
pub struct Snapshot {
    pub ifaces: Vec<IfaceInfo>,
    pub routes: Vec<RouteInfo>,
    /// Stato del gateway ZeroTier (solo dove supportato).
    pub gateway: Option<GatewayStatus>,
}

/// Stato attuale del gateway ZeroTier → LAN (letto senza privilegi).
#[derive(Clone, Debug, Default)]
pub struct GatewayStatus {
    /// IPEnableRouter nel registro.
    pub ip_router: bool,
    /// NAT presenti: (nome, prefisso interno).
    pub nats: Vec<(String, String)>,
    /// Attività pianificata di riapplicazione all'avvio presente.
    pub task: bool,
    /// Schede ZeroTier servite secondo la configurazione salvata dallo script.
    pub served: Vec<String>,
    /// Configurazione dello script presente (gateway installato).
    pub installed: bool,
}

/// Richiesta di configurazione del gateway.
#[derive(Clone, Debug, Default)]
#[cfg_attr(not(windows), allow(dead_code))]
pub struct GatewayRequest {
    /// Reti ZeroTier (16 hex) da servire; quelle mancanti vengono unite (join).
    pub network_ids: Vec<String>,
    /// Alias della scheda LAN; None = automatica (rotta di default).
    pub physical: Option<String>,
    pub no_nat: bool,
}

impl GatewayRequest {
    pub fn validate(&self) -> Result<(), String> {
        if self.network_ids.is_empty() {
            return Err("Seleziona almeno una rete ZeroTier".into());
        }
        for id in &self.network_ids {
            if id.len() != 16 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("ID rete ZeroTier non valido: '{id}' (16 caratteri esadecimali)"));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct AddRouteRequest {
    pub dest: String,
    pub prefix: u8,
    pub gateway: String,
    pub metric: u32,
    pub if_index: Option<u32>,
    #[allow(dead_code)] // informativo (log/anteprime future)
    pub if_name: String,
    pub persistent: bool,
}

impl AddRouteRequest {
    pub fn cidr(&self) -> String {
        format!("{}/{}", self.dest, self.prefix)
    }

    /// Valida e normalizza i valori: dopo questa chiamata `dest`/`gateway`
    /// contengono solo IPv4 canonici, sicuri da inserire in un comando.
    pub fn validated(&self) -> Result<AddRouteRequest, String> {
        let d = parse_ipv4(&self.dest).ok_or_else(|| format!("Rete non valida: '{}'", self.dest))?;
        if self.prefix > 32 {
            return Err(format!("Prefisso non valido: {}", self.prefix));
        }
        let m = mask_from_prefix(self.prefix);
        if d & !m != 0 {
            return Err(format!(
                "{}/{} ha bit host impostati: la rete corretta è {}/{}",
                self.dest,
                self.prefix,
                format_ipv4(d & m),
                self.prefix
            ));
        }
        let g = parse_ipv4(&self.gateway)
            .ok_or_else(|| format!("Gateway non valido: '{}'", self.gateway))?;
        if self.metric > 9999 {
            return Err("Metrica fuori intervallo (0–9999)".into());
        }
        Ok(AddRouteRequest {
            dest: format_ipv4(d),
            gateway: format_ipv4(g),
            ..self.clone()
        })
    }
}

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use self::windows::*;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use self::macos::*;

#[cfg(not(any(windows, target_os = "macos")))]
mod unsupported;
#[cfg(not(any(windows, target_os = "macos")))]
pub use self::unsupported::*;
