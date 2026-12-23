//! Backend macOS: letture via `netstat -rn -f inet` e `ifconfig -a` (nessuna elevazione),
//! scritture con `/sbin/route` dentro `osascript ... with administrator privileges`.
//! Persistenza tramite un LaunchDaemon gestito dall'app.

use std::process::Command;

use super::{AddRouteRequest, GatewayRequest, Snapshot};
use crate::model::{format_ipv4, parse_ipv4, IfaceInfo, RouteInfo};

pub const PLATFORM: &str = "macOS";
pub const METRICS_SUPPORTED: bool = false;
pub const GATEWAY_SUPPORTED: bool = false;
pub const PLATFORM_NOTES: &[&str] = &[
    "macOS NON usa metriche per scegliere la rotta: conta il prefisso più lungo (e l'ordine dei servizi di rete per la default). Per battere ZeroTier usa rotte più specifiche (split /24 → due /25).",
    "Una rotta con lo stesso prefisso di una già presente (es. la /24 di ZeroTier) viene rifiutata con 'File exists': usa lo split.",
    "Le rotte aggiunte con 'route' NON sopravvivono al riavvio: con 'Persistente' l'app le salva in un LaunchDaemon (/Library/LaunchDaemons/com.netroute.manager.routes.plist).",
];

const LABEL: &str = "com.netroute.manager.routes";
const PLIST: &str = "/Library/LaunchDaemons/com.netroute.manager.routes.plist";

fn run(cmd: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| format!("Impossibile eseguire {cmd}: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn osascript_admin(cmd: &str) -> Result<String, String> {
    let script = format!(
        "do shell script \"{}\" with administrator privileges",
        cmd.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let out = Command::new("osascript")
        .args(["-e", &script])
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok(if s.is_empty() { "Eseguito.".into() } else { s })
}

fn sq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

// ---------------------------------------------------------------- parsing

/// `default` → 0.0.0.0/0; `10.10.1` → 10.10.1.0/24; `10.10.1/24`; IP completo → /32.
fn parse_dest(s: &str) -> Option<(String, u8)> {
    let s = s.split('%').next()?;
    if s == "default" {
        return Some(("0.0.0.0".into(), 0));
    }
    let (addr, pfx) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s, None),
    };
    let mut octs: Vec<u8> = Vec::new();
    for o in addr.split('.') {
        octs.push(o.parse().ok()?);
    }
    if octs.is_empty() || octs.len() > 4 {
        return None;
    }
    let p: u8 = match pfx {
        Some(p) => p.parse().ok()?,
        None => (octs.len() * 8) as u8,
    };
    if p > 32 {
        return None;
    }
    while octs.len() < 4 {
        octs.push(0);
    }
    Some((format!("{}.{}.{}.{}", octs[0], octs[1], octs[2], octs[3]), p))
}

fn parse_netstat(text: &str) -> Vec<RouteInfo> {
    let mut routes = Vec::new();
    let mut in_table = false;
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.first() == Some(&"Destination") {
            in_table = true;
            continue;
        }
        if !in_table || cols.len() < 4 {
            continue;
        }
        let (dest, gw, flags, netif) = (cols[0], cols[1], cols[2], cols[3]);
        // Voci ARP/link-layer (gateway = MAC): non sono rotte "vere".
        if gw.contains(':') {
            continue;
        }
        let Some((d, p)) = parse_dest(dest) else { continue };
        let scoped = flags.contains('I');
        routes.push(RouteInfo {
            dest: d,
            prefix: p,
            gateway: gw.to_string(),
            if_name: if scoped { format!("{netif} (scoped)") } else { netif.to_string() },
            if_index: None,
            metric: None,
            if_metric: None,
            persistent: Some(false),
            // Le rotte "scoped" valgono solo per socket legati all'interfaccia.
            active: !scoped,
        });
    }
    routes
}

fn parse_ifconfig(text: &str) -> Vec<IfaceInfo> {
    let mut out: Vec<IfaceInfo> = Vec::new();
    let mut has_status: Vec<bool> = Vec::new();
    for line in text.lines() {
        if !line.starts_with(|c: char| c.is_whitespace()) && line.contains(": flags=") {
            let name = line.split(':').next().unwrap_or("").to_string();
            let flags = line
                .split('<')
                .nth(1)
                .and_then(|r| r.split('>').next())
                .unwrap_or("");
            out.push(IfaceInfo {
                index: None,
                name,
                metric: None,
                up: flags.split(',').any(|f| f == "UP"),
                ipv4: Vec::new(),
                forwarding: None,
            });
            has_status.push(false);
            continue;
        }
        let Some(cur) = out.last_mut() else { continue };
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("inet ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            let ip = parts.first().copied().unwrap_or("");
            let mut p = 32;
            if let Some(i) = parts.iter().position(|&x| x == "netmask") {
                if let Some(m) = parts.get(i + 1) {
                    if let Ok(v) = u32::from_str_radix(m.trim_start_matches("0x"), 16) {
                        p = v.count_ones();
                    }
                }
            }
            if parse_ipv4(ip).is_some() {
                cur.ipv4.push(format!("{ip}/{p}"));
            }
        } else if let Some(st) = t.strip_prefix("status: ") {
            *has_status.last_mut().unwrap() = true;
            cur.up = cur.up && st.trim() == "active";
        }
    }
    out
}

/// Rotte salvate nel LaunchDaemon: coppie (cidr, gateway).
fn persisted() -> Vec<(String, String)> {
    let Ok(text) = std::fs::read_to_string(PLIST) else { return Vec::new() };
    let key = "/sbin/route -n add -net ";
    let mut v = Vec::new();
    let mut rest = text.as_str();
    while let Some(i) = rest.find(key) {
        rest = &rest[i + key.len()..];
        let mut it = rest.split(|c: char| c.is_whitespace() || c == ';' || c == '<').filter(|s| !s.is_empty());
        if let (Some(c), Some(g)) = (it.next(), it.next()) {
            if !v.iter().any(|(a, b): &(String, String)| a == c && b == g) {
                v.push((c.to_string(), g.to_string()));
            }
        }
    }
    v
}

fn build_plist(entries: &[(String, String)]) -> String {
    let mut gws: Vec<&str> = entries.iter().map(|e| e.1.as_str()).collect();
    gws.sort();
    gws.dedup();
    let mut sh = String::new();
    // Attende che i gateway siano raggiungibili (al boot la rete può non essere pronta).
    for g in gws {
        sh += &format!("i=0; while [ $i -lt 60 ]; do /sbin/route -n get {g} >/dev/null 2>&1 && break; i=$((i+1)); sleep 2; done; ");
    }
    for (c, g) in entries {
        sh += &format!("/sbin/route -n add -net {c} {g}; ");
    }
    let sh = sh.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>{LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string><string>-c</string>
    <string>{sh}</string>
  </array>
  <key>RunAtLoad</key><true/>
</dict></plist>
"#
    )
}

/// Comando (da eseguire come root) che installa/rimuove il LaunchDaemon con queste voci.
fn plist_install_cmd(entries: &[(String, String)]) -> Result<String, String> {
    if entries.is_empty() {
        return Ok(format!("/bin/rm -f {}", sq(PLIST)));
    }
    let tmp = std::env::temp_dir().join(format!("netroute-{}.plist", std::process::id()));
    std::fs::write(&tmp, build_plist(entries)).map_err(|e| format!("Impossibile scrivere il plist: {e}"))?;
    let t = sq(&tmp.to_string_lossy());
    let p = sq(PLIST);
    Ok(format!(
        "/bin/cp {t} {p} && /usr/sbin/chown root:wheel {p} && /bin/chmod 644 {p} && /bin/rm -f {t}"
    ))
}

pub fn snapshot() -> Result<Snapshot, String> {
    let ifaces = parse_ifconfig(&run("/sbin/ifconfig", &["-a"])?);
    let mut routes = parse_netstat(&run("/usr/sbin/netstat", &["-rn", "-f", "inet"])?);
    let saved = persisted();
    for r in routes.iter_mut() {
        if saved.iter().any(|(c, g)| *c == r.cidr() && *g == r.gateway) {
            r.persistent = Some(true);
        }
    }
    for (c, g) in &saved {
        if routes.iter().any(|r| r.cidr() == *c && r.gateway == *g) {
            continue;
        }
        if let Some((d, p)) = c.split_once('/') {
            routes.push(RouteInfo {
                dest: d.to_string(),
                prefix: p.parse().unwrap_or(32),
                gateway: g.clone(),
                if_name: "(solo LaunchDaemon, non attiva)".into(),
                persistent: Some(true),
                active: false,
                ..Default::default()
            });
        }
    }
    routes.sort_by(|a, b| (parse_ipv4(&a.dest), a.prefix).cmp(&(parse_ipv4(&b.dest), b.prefix)));
    Ok(Snapshot { ifaces, routes, gateway: None })
}

// ---------------------------------------------------------------- scritture

fn add_cmd(r: &AddRouteRequest) -> Result<(String, AddRouteRequest), String> {
    let r = r.validated()?;
    Ok((format!("/sbin/route -n add -net {} {}", r.cidr(), r.gateway), r))
}

pub fn preview_add_command(req: &AddRouteRequest) -> String {
    match add_cmd(req) {
        Ok((c, r)) if r.persistent => format!("{c}    # + salvata nel LaunchDaemon"),
        Ok((c, _)) => c,
        Err(e) => format!("# {e}"),
    }
}

pub fn add_routes(reqs: &[AddRouteRequest]) -> Result<String, String> {
    let mut cmds = Vec::new();
    let mut saved = persisted();
    let mut changed = false;
    for r in reqs {
        let (c, r) = add_cmd(r)?;
        cmds.push(c);
        if r.persistent && !saved.iter().any(|(a, b)| *a == r.cidr() && *b == r.gateway) {
            saved.push((r.cidr(), r.gateway.clone()));
            changed = true;
        }
    }
    if changed {
        cmds.push(plist_install_cmd(&saved)?);
    }
    osascript_admin(&cmds.join(" && "))
}

fn delete_cmd(r: &RouteInfo) -> Result<String, String> {
    let d = format_ipv4(parse_ipv4(&r.dest).ok_or("Destinazione non valida")?);
    if r.prefix > 32 {
        return Err("Prefisso non valido".into());
    }
    Ok(if r.prefix == 32 {
        format!("/sbin/route -n delete -host {d}")
    } else {
        format!("/sbin/route -n delete -net {d}/{}", r.prefix)
    })
}

pub fn preview_delete_command(r: &RouteInfo) -> String {
    let mut s = if r.active {
        delete_cmd(r).unwrap_or_else(|e| format!("# {e}"))
    } else {
        String::new()
    };
    if r.persistent == Some(true) {
        if !s.is_empty() {
            s += "\n";
        }
        s += "# + rimozione dal LaunchDaemon";
    }
    s
}

pub fn delete_route(r: &RouteInfo) -> Result<String, String> {
    let mut cmds = Vec::new();
    if r.active {
        cmds.push(delete_cmd(r)?);
    }
    let mut saved = persisted();
    let before = saved.len();
    saved.retain(|(c, g)| !(*c == r.cidr() && *g == r.gateway));
    if saved.len() != before {
        cmds.push(plist_install_cmd(&saved)?);
    }
    if cmds.is_empty() {
        return Err("Niente da rimuovere".into());
    }
    osascript_admin(&cmds.join(" && "))
}

pub fn preview_metric_command(_iface: &IfaceInfo, _metric: u32) -> String {
    "# macOS non usa metriche d'interfaccia: usa networksetup -ordernetworkservices".into()
}

pub fn set_interface_metric(_iface: &IfaceInfo, _metric: u32) -> Result<String, String> {
    Err("Su macOS la metrica d'interfaccia non esiste: conta l'ordine dei servizi (networksetup -ordernetworkservices) o una rotta più specifica.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dest_parsing() {
        assert_eq!(parse_dest("default"), Some(("0.0.0.0".into(), 0)));
        assert_eq!(parse_dest("10.10.1"), Some(("10.10.1.0".into(), 24)));
        assert_eq!(parse_dest("10.10.1/24"), Some(("10.10.1.0".into(), 24)));
        assert_eq!(parse_dest("127"), Some(("127.0.0.0".into(), 8)));
        assert_eq!(parse_dest("10.0.0.1"), Some(("10.0.0.1".into(), 32)));
        assert_eq!(parse_dest("224.0.0/4"), Some(("224.0.0.0".into(), 4)));
    }

    #[test]
    fn plist_roundtrip() {
        let e = vec![("10.10.1.0/25".to_string(), "10.0.0.1".to_string())];
        let x = build_plist(&e);
        assert!(x.contains("&gt;/dev/null 2&gt;&amp;1"));
        assert!(x.contains("/sbin/route -n add -net 10.10.1.0/25 10.0.0.1;"));
    }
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

// ---------------------------------------------------------------- test percorso (senza admin)

fn run_probe(bin: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(bin).args(args).output().map_err(|e| format!("Impossibile avviare {bin}: {e}"))?;
    let mut s = String::from_utf8_lossy(&out.stdout).to_string();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    Ok(s.trim().to_string())
}

pub fn ping(ip: &str) -> Result<String, String> {
    let ip = parse_ipv4(ip).map(format_ipv4).ok_or("IP non valido")?;
    run_probe("/sbin/ping", &["-c", "3", "-t", "4", &ip])
}

pub fn traceroute(ip: &str) -> Result<String, String> {
    let ip = parse_ipv4(ip).map(format_ipv4).ok_or("IP non valido")?;
    run_probe("/usr/sbin/traceroute", &["-n", "-m", "5", "-q", "1", "-w", "1", &ip])
}
