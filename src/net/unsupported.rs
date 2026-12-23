//! Stub per sistemi non supportati: fa compilare il progetto ovunque.

use super::{AddRouteRequest, GatewayRequest, Snapshot};
use crate::model::{IfaceInfo, RouteInfo};

pub const GATEWAY_SUPPORTED: bool = false;

pub const PLATFORM: &str = "non supportata";
pub const METRICS_SUPPORTED: bool = false;
pub const PLATFORM_NOTES: &[&str] = &["Piattaforma non supportata: solo Windows e macOS."];

const NO: &str = "Piattaforma non supportata (solo Windows e macOS)";

pub fn snapshot() -> Result<Snapshot, String> {
    Err(NO.into())
}
pub fn preview_add_command(_req: &AddRouteRequest) -> String {
    format!("# {NO}")
}
pub fn add_routes(_reqs: &[AddRouteRequest]) -> Result<String, String> {
    Err(NO.into())
}
pub fn preview_delete_command(_r: &RouteInfo) -> String {
    format!("# {NO}")
}
pub fn delete_route(_r: &RouteInfo) -> Result<String, String> {
    Err(NO.into())
}
pub fn preview_metric_command(_iface: &IfaceInfo, _metric: u32) -> String {
    format!("# {NO}")
}
pub fn set_interface_metric(_iface: &IfaceInfo, _metric: u32) -> Result<String, String> {
    Err(NO.into())
}

// ---------------------------------------------------------------- gateway ZeroTier (solo Windows per ora)

pub fn preview_gateway_command(_req: &GatewayRequest) -> String {
    "# Gateway ZeroTier disponibile per ora solo su Windows".into()
}
pub fn gateway_apply(_req: &GatewayRequest) -> Result<String, String> {
    Err("Gateway ZeroTier disponibile per ora solo su Windows".into())
}
pub fn gateway_remove() -> Result<String, String> {
    Err("Gateway ZeroTier disponibile per ora solo su Windows".into())
}
pub fn ping(_ip: &str) -> Result<String, String> {
    Err(NO.into())
}
pub fn traceroute(_ip: &str) -> Result<String, String> {
    Err(NO.into())
}
