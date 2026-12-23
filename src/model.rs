//! Tipi dati comuni, helper IPv4 e logica "chi vince".

#[derive(Clone, Debug, Default)]
pub struct IfaceInfo {
    /// InterfaceIndex (Windows); None su macOS.
    pub index: Option<u32>,
    /// Alias/nome (es. "Ethernet", "en0").
    pub name: String,
    /// InterfaceMetric (Windows); None su macOS.
    pub metric: Option<u32>,
    pub up: bool,
    /// Indirizzi in forma "a.b.c.d/p".
    pub ipv4: Vec<String>,
    /// Inoltro IP abilitato sulla scheda (Windows); None se non noto.
    pub forwarding: Option<bool>,
}

impl IfaceInfo {
    pub fn is_zerotier(&self) -> bool {
        is_zerotier_name(&self.name)
    }

    /// ID rete ZeroTier dal nome scheda Windows "ZeroTier One [<16 hex>]".
    pub fn zt_network_id(&self) -> Option<String> {
        let s = self.name.rfind('[')?;
        let e = self.name[s..].find(']')? + s;
        let id = &self.name[s + 1..e];
        (id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit())).then(|| id.to_ascii_lowercase())
    }

    /// Prima subnet IPv4 della scheda: (ip, "rete/prefisso").
    pub fn first_subnet(&self) -> Option<(String, String)> {
        let (a, p) = parse_cidr(self.ipv4.first()?)?;
        Some((format_ipv4(a), format!("{}/{}", format_ipv4(a & mask_from_prefix(p)), p)))
    }

    /// Vero se `ip` cade in una delle subnet configurate sull'interfaccia.
    pub fn contains(&self, ip: u32) -> bool {
        self.ipv4.iter().any(|a| match parse_cidr(a) {
            Some((addr, p)) if p > 0 => {
                let m = mask_from_prefix(p);
                (addr & m) == (ip & m)
            }
            _ => false,
        })
    }

    pub fn label(&self) -> String {
        let idx = self.index.map(|i| format!("[{i}] ")).unwrap_or_default();
        let ips = if self.ipv4.is_empty() {
            String::new()
        } else {
            format!(" — {}", self.ipv4.join(", "))
        };
        format!("{idx}{}{ips}", self.name)
    }
}

#[derive(Clone, Debug, Default)]
pub struct RouteInfo {
    /// Es. "10.10.1.0".
    pub dest: String,
    /// Es. 24.
    pub prefix: u8,
    /// Valore grezzo: "10.0.0.1", "0.0.0.0" (on-link su Windows), "link#6" (macOS).
    pub gateway: String,
    pub if_name: String,
    pub if_index: Option<u32>,
    /// RouteMetric (Windows); None su macOS.
    pub metric: Option<u32>,
    /// InterfaceMetric dell'interfaccia di uscita (Windows).
    pub if_metric: Option<u32>,
    /// Some(true) se sopravvive al riavvio (PersistentStore / LaunchDaemon).
    pub persistent: Option<bool>,
    /// Presente nella tabella attiva e usabile per la selezione.
    pub active: bool,
}

impl RouteInfo {
    pub fn cidr(&self) -> String {
        format!("{}/{}", self.dest, self.prefix)
    }

    pub fn is_zerotier(&self) -> bool {
        is_zerotier_name(&self.if_name)
    }

    /// Metrica usata dal sistema: su Windows RouteMetric + InterfaceMetric.
    pub fn effective_metric(&self) -> Option<u32> {
        match (self.metric, self.if_metric) {
            (Some(r), Some(i)) => Some(r.saturating_add(i)),
            (Some(r), None) => Some(r),
            _ => None,
        }
    }

    pub fn gateway_display(&self) -> String {
        if self.gateway == "0.0.0.0" || self.gateway.is_empty() {
            "On-link".to_string()
        } else {
            self.gateway.clone()
        }
    }

    #[allow(dead_code)]
    pub fn tag(&self) -> &'static str {
        if self.is_zerotier() {
            "ZeroTier"
        } else {
            "locale"
        }
    }
}

pub fn is_zerotier_name(n: &str) -> bool {
    let n = n.to_ascii_lowercase();
    n.contains("zerotier") || n.starts_with("zt") || n.starts_with("feth")
}

// ---------------------------------------------------------------- IPv4

pub fn parse_ipv4(s: &str) -> Option<u32> {
    let mut v: u32 = 0;
    let mut n = 0;
    for p in s.trim().split('.') {
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let o: u32 = p.parse().ok()?;
        if o > 255 {
            return None;
        }
        v = (v << 8) | o;
        n += 1;
    }
    if n == 4 {
        Some(v)
    } else {
        None
    }
}

pub fn format_ipv4(v: u32) -> String {
    format!("{}.{}.{}.{}", v >> 24, (v >> 16) & 255, (v >> 8) & 255, v & 255)
}

pub fn mask_from_prefix(p: u8) -> u32 {
    if p == 0 {
        0
    } else if p >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - p)
    }
}

/// "a.b.c.d/p" → (indirizzo, prefisso). Senza "/" vale /32.
pub fn parse_cidr(s: &str) -> Option<(u32, u8)> {
    let s = s.trim();
    match s.split_once('/') {
        Some((a, p)) => {
            let p: u8 = p.trim().parse().ok()?;
            if p > 32 {
                return None;
            }
            Some((parse_ipv4(a)?, p))
        }
        None => Some((parse_ipv4(s)?, 32)),
    }
}

/// Divide una rete in due metà col prefisso +1 (es. /24 → due /25).
pub fn split_halves(net: u32, prefix: u8) -> Option<[(u32, u8); 2]> {
    if prefix >= 32 {
        return None;
    }
    let base = net & mask_from_prefix(prefix);
    let np = prefix + 1;
    let half = 1u32 << (32 - np);
    Some([(base, np), (base + half, np)])
}

/// IP "rappresentativo" di una subnet da usare come sonda (rete + 10, se c'è spazio).
pub fn probe_ip(net: u32, prefix: u8) -> u32 {
    let base = net & mask_from_prefix(prefix);
    if prefix <= 27 {
        base + 10
    } else if prefix < 31 {
        base + 1
    } else {
        base
    }
}

// ---------------------------------------------------------------- chi vince

pub struct WinnerResult {
    pub winner: usize,
    /// Tutte le rotte attive col prefisso vincente.
    pub candidates: Vec<usize>,
    pub best_prefix: u8,
    /// Pareggio di metrica tra candidati.
    pub tie: bool,
    /// False se le metriche non sono note (macOS): con più candidati l'esito non è deducibile.
    pub metrics_known: bool,
}

/// Regola del sistema: vince il prefisso più lungo; a parità, la metrica effettiva più bassa.
pub fn winner_for(routes: &[RouteInfo], target: u32) -> Option<WinnerResult> {
    let matches = |r: &RouteInfo| -> bool {
        if !r.active {
            return false;
        }
        match parse_ipv4(&r.dest) {
            Some(d) => {
                let m = mask_from_prefix(r.prefix);
                (target & m) == (d & m)
            }
            None => false,
        }
    };

    let best = routes.iter().filter(|r| matches(r)).map(|r| r.prefix).max()?;
    let cand: Vec<usize> = routes
        .iter()
        .enumerate()
        .filter(|(_, r)| r.prefix == best && matches(r))
        .map(|(i, _)| i)
        .collect();

    let key = |i: usize| routes[i].effective_metric().unwrap_or(u32::MAX);
    let winner = *cand.iter().min_by_key(|&&i| key(i))?;
    let min = key(winner);
    let tie = cand.iter().filter(|&&i| key(i) == min).count() > 1;
    let metrics_known = cand.iter().all(|&i| routes[i].effective_metric().is_some());
    Some(WinnerResult {
        winner,
        candidates: cand,
        best_prefix: best,
        tie,
        metrics_known,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(dest: &str, p: u8, gw: &str, ifn: &str, m: u32, im: u32) -> RouteInfo {
        RouteInfo {
            dest: dest.into(),
            prefix: p,
            gateway: gw.into(),
            if_name: ifn.into(),
            metric: Some(m),
            if_metric: Some(im),
            active: true,
            ..Default::default()
        }
    }

    #[test]
    fn ipv4_roundtrip() {
        assert_eq!(parse_ipv4("10.10.1.10"), Some(0x0A0A010A));
        assert_eq!(format_ipv4(0x0A0A010A), "10.10.1.10");
        assert_eq!(parse_ipv4("1.2.3"), None);
        assert_eq!(parse_ipv4("1.2.3.256"), None);
        assert_eq!(parse_ipv4("1.2.3.-1"), None);
    }

    #[test]
    fn local_beats_zerotier_by_metric() {
        let routes = vec![
            r("10.10.1.0", 24, "10.147.17.254", "ZeroTier One [x]", 256, 35),
            r("10.10.1.0", 24, "10.0.0.1", "Ethernet", 1, 25),
            r("0.0.0.0", 0, "10.0.0.1", "Ethernet", 256, 25),
        ];
        let w = winner_for(&routes, parse_ipv4("10.10.1.10").unwrap()).unwrap();
        assert_eq!(w.winner, 1);
        assert_eq!(w.best_prefix, 24);
        assert!(!w.tie);
    }

    #[test]
    fn longer_prefix_wins() {
        let routes = vec![
            r("10.10.1.0", 24, "10.147.17.254", "ZeroTier One [x]", 1, 1),
            r("10.10.1.0", 25, "10.0.0.1", "Ethernet", 500, 500),
        ];
        let w = winner_for(&routes, parse_ipv4("10.10.1.10").unwrap()).unwrap();
        assert_eq!(w.winner, 1);
        // .200 cade nella seconda metà: vince ancora la /24 ZeroTier
        let w = winner_for(&routes, parse_ipv4("10.10.1.200").unwrap()).unwrap();
        assert_eq!(w.winner, 0);
    }

    #[test]
    fn tie_detected() {
        let routes = vec![
            r("10.10.4.0", 24, "10.147.17.254", "ZeroTier One [x]", 256, 25),
            r("10.10.4.0", 24, "10.0.0.1", "Ethernet", 256, 25),
        ];
        let w = winner_for(&routes, parse_ipv4("10.10.4.10").unwrap()).unwrap();
        assert!(w.tie);
    }

    #[test]
    fn split() {
        let h = split_halves(parse_ipv4("10.10.1.0").unwrap(), 24).unwrap();
        assert_eq!(format_ipv4(h[0].0), "10.10.1.0");
        assert_eq!(format_ipv4(h[1].0), "10.10.1.128");
        assert_eq!(h[0].1, 25);
    }
}

/// Reti private RFC 1918 (10/8, 172.16/12, 192.168/16) e CGNAT 100.64/10.
pub fn is_private(ip: u32) -> bool {
    ip >> 24 == 10 || ip >> 20 == 0xAC1 || ip >> 16 == 0xC0A8 || ip >> 22 == 0x191
}

/// Salti di un traceroute (Windows `tracert -d` o macOS `traceroute -n`): (numero, IP se ha risposto).
pub fn parse_hops(text: &str) -> Vec<(u32, Option<u32>)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut tok = line.split_whitespace();
        let Some(n) = tok.next().and_then(|t| t.parse::<u32>().ok()) else { continue };
        if n == 0 || n > 64 {
            continue;
        }
        let ip = line
            .split(|c: char| c.is_whitespace() || c == '[' || c == ']' || c == '(' || c == ')')
            .filter_map(parse_ipv4)
            .last();
        out.push((n, ip));
    }
    out
}

#[cfg(test)]
mod tests_probe {
    use super::*;

    #[test]
    fn hops_windows_and_mac() {
        let win = "Rilevamento instradamento verso 10.10.1.10 su un massimo di 5 punti di passaggio\n\n  1    <1 ms    <1 ms    <1 ms  10.0.0.1\n  2     1 ms     1 ms     1 ms  10.10.1.10\n\nRilevamento completato.\n";
        assert_eq!(parse_hops(win), vec![(1, parse_ipv4("10.0.0.1")), (2, parse_ipv4("10.10.1.10"))]);
        let mac = "traceroute to 10.10.1.10 (10.10.1.10), 5 hops max, 52 byte packets\n 1  10.147.17.1  12.1 ms\n 2  *\n";
        assert_eq!(parse_hops(mac), vec![(1, parse_ipv4("10.147.17.1")), (2, None)]);
    }

    #[test]
    fn private_ranges() {
        for p in ["10.1.2.3", "172.16.0.1", "172.31.255.1", "192.168.0.1", "100.64.0.1"] {
            assert!(is_private(parse_ipv4(p).unwrap()), "{p}");
        }
        for p in ["172.32.0.1", "8.8.8.8", "224.0.0.1"] {
            assert!(!is_private(parse_ipv4(p).unwrap()), "{p}");
        }
    }
}
