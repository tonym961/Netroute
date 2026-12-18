//! Backend Windows: letture via PowerShell (`ConvertTo-Json`, nessuna elevazione),
//! scritture in una PowerShell elevata (UAC) che scrive l'esito reale su un file di log.

use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::Value;

use super::AddRouteRequest;
use crate::model::{parse_ipv4, IfaceInfo, RouteInfo};

pub const PLATFORM: &str = "Windows";
pub const METRICS_SUPPORTED: bool = true;
pub const PLATFORM_NOTES: &[&str] = &[
    "Metrica effettiva = metrica interfaccia + metrica rotta: a parità di prefisso vince la più bassa.",
    "Ogni scrittura chiede conferma UAC; le letture non richiedono privilegi.",
    "Rotta persistente = salvata sia nell'ActiveStore che nel PersistentStore (sopravvive al riavvio).",
];

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

// ---------------------------------------------------------------- PowerShell

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

/// Esegue uno script PowerShell passandolo come -EncodedCommand (niente problemi di quoting).
fn ps(script: &str) -> Result<String, String> {
    let full = format!(
        "$ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[System.Text.Encoding]::UTF8; {script}"
    );
    let bytes: Vec<u8> = full.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand"])
        .arg(b64(&bytes))
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Impossibile avviare PowerShell: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout)
        .trim_start_matches('\u{feff}')
        .to_string();
    if !out.status.success() {
        let err = clixml_to_text(&String::from_utf8_lossy(&out.stderr));
        return Err(if err.is_empty() { stdout.trim().to_string() } else { err });
    }
    Ok(stdout)
}

/// Con -EncodedCommand gli errori arrivano in formato CLIXML: estrae il testo leggibile.
fn clixml_to_text(s: &str) -> String {
    let s = s.trim();
    if !s.starts_with("#< CLIXML") {
        return s.to_string();
    }
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("<S S=\"Error\">") {
        rest = &rest[i + 13..];
        let end = rest.find("</S>").unwrap_or(rest.len());
        out += &rest[..end];
        rest = &rest[end..];
    }
    out.replace("_x000D__x000A_", "\n")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
        .lines()
        .map(str::trim_end)
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .to_string()
}

fn q(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// Esegue i comandi in una PowerShell elevata (un solo prompt UAC) e restituisce
/// l'esito reale di ciascun comando letto da un file di log temporaneo.
fn run_elevated(cmds: &[String]) -> Result<String, String> {
    if cmds.is_empty() {
        return Err("Nessun comando da eseguire".into());
    }
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let base = format!("netroute-{}-{}", std::process::id(), n);
    let dir = std::env::temp_dir();
    let ps1 = dir.join(format!("{base}.ps1"));
    let log = dir.join(format!("{base}.log"));
    let log_s = log.to_string_lossy().to_string();
    let ps1_s = ps1.to_string_lossy().to_string();

    let mut s = String::from("\u{feff}$ErrorActionPreference='Stop'\r\n$out = New-Object System.Collections.Generic.List[string]\r\n");
    for c in cmds {
        s += &format!(
            "try {{ {c} | Out-Null; $out.Add('OK   ' + {lbl}) }} catch {{ $out.Add('ERR  ' + {lbl} + '  →  ' + $_.Exception.Message) }}\r\n",
            lbl = q(c)
        );
    }
    s += &format!("$out | Set-Content -LiteralPath {} -Encoding UTF8\r\n", q(&log_s));
    std::fs::write(&ps1, s.as_bytes()).map_err(|e| format!("Impossibile scrivere lo script temporaneo: {e}"))?;
    let _ = std::fs::remove_file(&log);

    let launcher = format!(
        "$ErrorActionPreference='Stop'; try {{ $p = Start-Process -FilePath powershell.exe -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',{}); exit $p.ExitCode }} catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit 2 }}",
        q(&format!("\"{ps1_s}\""))
    );
    let res = ps(&launcher);
    let _ = std::fs::remove_file(&ps1);
    if let Err(e) = res {
        let _ = std::fs::remove_file(&log);
        return Err(format!("Elevazione annullata o non riuscita: {e}"));
    }
    let text = std::fs::read_to_string(&log)
        .map_err(|_| "Nessun esito: lo script elevato non ha scritto il log".to_string())?;
    let _ = std::fs::remove_file(&log);
    let text = text.trim_start_matches('\u{feff}').trim().to_string();
    if text.lines().any(|l| l.starts_with("ERR")) {
        Err(text)
    } else {
        Ok(text)
    }
}

// ---------------------------------------------------------------- letture

fn as_array(v: &Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a.clone(),
        Value::Null => Vec::new(),
        other => vec![other.clone()],
    }
}

fn s_of(o: &Value, k: &str) -> String {
    match o.get(k) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(v) => v.to_string(),
    }
}

fn u_of(o: &Value, k: &str) -> Option<u32> {
    o.get(k).and_then(|v| v.as_u64()).map(|v| v as u32)
}

const SNAPSHOT_PS: &str = r#"
function Get-NrmRoutes($store) {
  ,@(Get-NetRoute -AddressFamily IPv4 -PolicyStore $store -ErrorAction SilentlyContinue | ForEach-Object {
    [pscustomobject]@{ D=[string]$_.DestinationPrefix; N=[string]$_.NextHop; M=[int]$_.RouteMetric; I=[int]$_.InterfaceIndex; A=[string]$_.InterfaceAlias } })
}
$ifs = @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object {
  [pscustomobject]@{ I=[int]$_.InterfaceIndex; A=[string]$_.InterfaceAlias; M=[int]$_.InterfaceMetric; C=[string]$_.ConnectionState } })
$ips = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object {
  [pscustomobject]@{ I=[int]$_.InterfaceIndex; IP=[string]$_.IPAddress; P=[int]$_.PrefixLength } })
ConvertTo-Json -Compress -Depth 4 -InputObject ([pscustomobject]@{ active=(Get-NrmRoutes 'ActiveStore'); persistent=(Get-NrmRoutes 'PersistentStore'); ifs=$ifs; ips=$ips })
"#;

pub fn snapshot() -> Result<(Vec<IfaceInfo>, Vec<RouteInfo>), String> {
    let out = ps(SNAPSHOT_PS)?;
    let v: Value = serde_json::from_str(out.trim())
        .map_err(|e| format!("Output PowerShell non interpretabile: {e}"))?;

    // Interfacce
    let ips = as_array(&v["ips"]);
    let mut ifaces: Vec<IfaceInfo> = as_array(&v["ifs"])
        .iter()
        .map(|o| {
            let idx = u_of(o, "I");
            IfaceInfo {
                index: idx,
                name: s_of(o, "A"),
                metric: u_of(o, "M"),
                up: s_of(o, "C").eq_ignore_ascii_case("Connected"),
                ipv4: ips
                    .iter()
                    .filter(|a| u_of(a, "I") == idx)
                    .map(|a| format!("{}/{}", s_of(a, "IP"), u_of(a, "P").unwrap_or(32)))
                    .collect(),
            }
        })
        .collect();
    ifaces.sort_by_key(|i| i.index);

    let if_metric = |idx: Option<u32>| -> Option<u32> {
        ifaces.iter().find(|i| i.index == idx && idx.is_some()).and_then(|i| i.metric)
    };

    let parse_route = |o: &Value| -> Option<(String, u8, String, u32, u32, String)> {
        let d = s_of(o, "D");
        let (dest, p) = d.split_once('/')?;
        parse_ipv4(dest)?;
        Some((
            dest.to_string(),
            p.parse().ok()?,
            s_of(o, "N"),
            u_of(o, "M").unwrap_or(0),
            u_of(o, "I").unwrap_or(0),
            s_of(o, "A"),
        ))
    };

    let persistent: Vec<_> = as_array(&v["persistent"]).iter().filter_map(parse_route).collect();
    let mut used = vec![false; persistent.len()];
    let mut routes = Vec::new();

    for o in as_array(&v["active"]).iter() {
        let Some((dest, prefix, gw, m, idx, alias)) = parse_route(o) else { continue };
        let pi = persistent
            .iter()
            .position(|p| p.0 == dest && p.1 == prefix && p.2 == gw && (p.4 == 0 || p.4 == idx));
        if let Some(pi) = pi {
            used[pi] = true;
        }
        routes.push(RouteInfo {
            dest,
            prefix,
            gateway: gw,
            if_name: alias,
            if_index: Some(idx),
            metric: Some(m),
            if_metric: if_metric(Some(idx)),
            persistent: Some(pi.is_some()),
            active: true,
        });
    }
    // Rotte persistenti che non sono attive (es. interfaccia scollegata).
    for (i, p) in persistent.into_iter().enumerate() {
        if used[i] {
            continue;
        }
        let (dest, prefix, gw, m, idx, alias) = p;
        routes.push(RouteInfo {
            dest,
            prefix,
            gateway: gw,
            if_name: format!("{alias} (solo persistente)"),
            if_index: if idx == 0 { None } else { Some(idx) },
            metric: Some(m),
            if_metric: None,
            persistent: Some(true),
            active: false,
        });
    }
    routes.sort_by(|a, b| {
        (parse_ipv4(&a.dest), a.prefix, a.effective_metric())
            .cmp(&(parse_ipv4(&b.dest), b.prefix, b.effective_metric()))
    });
    Ok((ifaces, routes))
}

#[allow(dead_code)]
pub fn list_interfaces() -> Result<Vec<IfaceInfo>, String> {
    snapshot().map(|s| s.0)
}

#[allow(dead_code)]
pub fn list_routes() -> Result<Vec<RouteInfo>, String> {
    snapshot().map(|s| s.1)
}

// ---------------------------------------------------------------- scritture

fn add_command(r: &AddRouteRequest) -> Result<String, String> {
    let r = r.validated()?;
    let idx = r
        .if_index
        .ok_or_else(|| "Seleziona l'interfaccia di uscita".to_string())?;
    let mut c = format!(
        "New-NetRoute -DestinationPrefix {} -InterfaceIndex {idx} -NextHop {} -RouteMetric {}",
        q(&r.cidr()),
        q(&r.gateway),
        r.metric
    );
    // Senza -PolicyStore la rotta va in ActiveStore + PersistentStore (attiva subito e al riavvio).
    if !r.persistent {
        c += " -PolicyStore ActiveStore";
    }
    Ok(c)
}

pub fn preview_add_command(req: &AddRouteRequest) -> String {
    add_command(req).unwrap_or_else(|e| format!("# {e}"))
}

pub fn add_routes(reqs: &[AddRouteRequest]) -> Result<String, String> {
    let cmds = reqs.iter().map(add_command).collect::<Result<Vec<_>, _>>()?;
    run_elevated(&cmds)
}

#[allow(dead_code)]
pub fn add_route(req: &AddRouteRequest) -> Result<String, String> {
    add_routes(std::slice::from_ref(req))
}

fn delete_commands(r: &RouteInfo) -> Result<Vec<String>, String> {
    let d = parse_ipv4(&r.dest).ok_or("Destinazione non valida")?;
    let g = parse_ipv4(&r.gateway).ok_or("Gateway non valido")?;
    let cidr = format!("{}/{}", crate::model::format_ipv4(d), r.prefix);
    let gw = crate::model::format_ipv4(g);
    let mut cmds = Vec::new();
    if r.active {
        let idx = r.if_index.ok_or("Indice interfaccia sconosciuto")?;
        cmds.push(format!(
            "Get-NetRoute -AddressFamily IPv4 -DestinationPrefix {} -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object {{ $_.NextHop -eq {} -and $_.InterfaceIndex -eq {idx} }} | Remove-NetRoute -Confirm:$false",
            q(&cidr),
            q(&gw)
        ));
    }
    if r.persistent == Some(true) {
        cmds.push(format!(
            "Get-NetRoute -AddressFamily IPv4 -DestinationPrefix {} -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Where-Object {{ $_.NextHop -eq {} }} | Remove-NetRoute -Confirm:$false",
            q(&cidr),
            q(&gw)
        ));
    }
    Ok(cmds)
}

pub fn preview_delete_command(r: &RouteInfo) -> String {
    match delete_commands(r) {
        Ok(c) => c.join("\n"),
        Err(e) => format!("# {e}"),
    }
}

pub fn delete_route(r: &RouteInfo) -> Result<String, String> {
    run_elevated(&delete_commands(r)?)
}

pub fn preview_metric_command(iface: &IfaceInfo, metric: u32) -> String {
    match iface.index {
        Some(i) => format!("Set-NetIPInterface -InterfaceIndex {i} -AddressFamily IPv4 -InterfaceMetric {metric}"),
        None => "# indice interfaccia sconosciuto".into(),
    }
}

pub fn set_interface_metric(iface: &IfaceInfo, metric: u32) -> Result<String, String> {
    if iface.index.is_none() {
        return Err("Indice interfaccia sconosciuto".into());
    }
    if !(1..=9999).contains(&metric) {
        return Err("Metrica fuori intervallo (1–9999)".into());
    }
    run_elevated(&[preview_metric_command(iface, metric)])
}

#[cfg(test)]
mod tests {
    #[test]
    #[ignore]
    fn live_snapshot() {
        let (i, r) = super::snapshot().unwrap();
        for x in &i {
            println!("IF {:?}", x);
        }
        for x in r.iter().filter(|r| r.dest.starts_with("192.168.")) {
            println!("RT {} via {} if={} eff={:?} pers={:?} act={}", x.cidr(), x.gateway_display(), x.if_name, x.effective_metric(), x.persistent, x.active);
        }
        for ip in ["10.10.1.10", "10.10.3.10", "10.10.5.10"] {
            let w = crate::model::winner_for(&r, crate::model::parse_ipv4(ip).unwrap()).unwrap();
            println!("WIN {ip} -> {} via {} ({}) tie={}", r[w.winner].cidr(), r[w.winner].gateway, r[w.winner].if_name, w.tie);
        }
    }
}
