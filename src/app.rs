//! GUI egui. Le operazioni di rete girano su un thread worker (la GUI non si blocca
//! durante i prompt UAC / password); l'esito torna via canale.

use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{channel, Receiver, Sender};

use eframe::egui::{self, Color32, RichText};

use crate::model::{self, IfaceInfo, RouteInfo};
use crate::net::{self, AddRouteRequest, GatewayRequest, GatewayStatus, Snapshot};

const ZT_COLOR: Color32 = Color32::from_rgb(230, 150, 40);
const LOCAL_COLOR: Color32 = Color32::from_rgb(80, 180, 90);
const ERR_COLOR: Color32 = Color32::from_rgb(225, 75, 65);
const WARN_COLOR: Color32 = Color32::from_rgb(230, 190, 50);
/// Valori iniziali (gateway locale e subnet) letti da un file locale, mai nel codice:
/// Windows `%APPDATA%\NetRoute\defaults.txt`, macOS `~/Library/Application Support/NetRoute/defaults.txt`.
/// Righe `gateway=a.b.c.d` e `subnets=x.y.z.0/24, ...`. Viene riscritto all'uscita.
fn defaults_path() -> Option<std::path::PathBuf> {
    let base = if cfg!(windows) {
        std::path::PathBuf::from(std::env::var_os("APPDATA")?)
    } else {
        std::path::PathBuf::from(std::env::var_os("HOME")?).join("Library/Application Support")
    };
    Some(base.join("NetRoute").join("defaults.txt"))
}

fn load_defaults() -> (String, String) {
    let text = defaults_path().and_then(|p| std::fs::read_to_string(p).ok()).unwrap_or_default();
    let get = |k: &str| {
        text.lines()
            .find_map(|l| l.trim().strip_prefix(k).and_then(|r| r.trim_start().strip_prefix('=')))
            .map(|v| v.trim().to_string())
            .unwrap_or_default()
    };
    (get("gateway"), get("subnets"))
}

fn save_defaults(gw: &str, subnets: &str) {
    if let Some(p) = defaults_path() {
        if let Some(d) = p.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let _ = std::fs::write(p, format!("gateway={gw}\nsubnets={subnets}\n"));
    }
}

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Routes,
    Ifaces,
    Add,
    Winner,
    Gateway,
}

enum Job {
    Refresh,
    Add(Vec<AddRouteRequest>),
    Delete(RouteInfo),
    SetMetric(IfaceInfo, u32),
    GatewayApply(GatewayRequest),
    GatewayRemove,
}

enum Done {
    Snapshot(Result<Snapshot, String>),
    Action(String, Result<String, String>),
}

pub struct NetApp {
    tab: Tab,
    ifaces: Vec<IfaceInfo>,
    routes: Vec<RouteInfo>,
    busy: bool,
    tx: Sender<Done>,
    rx: Receiver<Done>,
    status: String,
    status_err: bool,
    keep_status: bool,
    log: Vec<(bool, String)>,

    // Rotte
    filter: String,
    only_interesting: bool,
    confirm_delete: Option<RouteInfo>,

    // Interfacce
    metric_edits: HashMap<String, u32>,

    // Aggiungi
    f_dest: String,
    f_prefix: String,
    f_gateway: String,
    f_metric: String,
    f_iface: String,
    f_persistent: bool,
    f_split: bool,

    // Chi vince
    check_ip: String,
    targets: String,
    targets_gw: String,
    fix_split: bool,

    // Gateway ZeroTier
    gw_status: Option<GatewayStatus>,
    gw_sel: HashSet<String>,
    gw_sel_init: bool,
    gw_join: String,
    gw_phy: String,
    gw_nonat: bool,
    gw_confirm_remove: bool,
    gw_output: Option<(bool, String)>,
}

impl NetApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let (def_gw, def_targets) = load_defaults();
        setup_fonts(&cc.egui_ctx);
        let (tx, rx) = channel();
        let mut app = Self {
            tab: if std::env::args().any(|a| a == "--gateway") { Tab::Gateway } else { Tab::Winner },
            ifaces: Vec::new(),
            routes: Vec::new(),
            busy: false,
            tx,
            rx,
            status: String::new(),
            status_err: false,
            keep_status: false,
            log: Vec::new(),
            filter: String::new(),
            only_interesting: true,
            confirm_delete: None,
            metric_edits: HashMap::new(),
            f_dest: String::new(),
            f_prefix: "24".into(),
            f_gateway: def_gw.clone(),
            f_metric: "1".into(),
            f_iface: String::new(),
            f_persistent: true,
            f_split: !net::METRICS_SUPPORTED,
            check_ip: String::new(),
            targets: def_targets,
            targets_gw: def_gw,
            fix_split: !net::METRICS_SUPPORTED,
            gw_status: None,
            gw_sel: HashSet::new(),
            gw_sel_init: false,
            gw_join: String::new(),
            gw_phy: String::new(),
            gw_nonat: false,
            gw_confirm_remove: false,
            gw_output: None,
        };
        app.start(&cc.egui_ctx, Job::Refresh);
        app
    }

    fn start(&mut self, ctx: &egui::Context, job: Job) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.status = match &job {
            Job::Refresh => "Lettura rotte e interfacce…".into(),
            _ => "In attesa della conferma amministratore…".into(),
        };
        self.status_err = false;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let done = match job {
                Job::Refresh => Done::Snapshot(net::snapshot()),
                Job::Add(reqs) => {
                    let l = reqs
                        .iter()
                        .map(|r| format!("{} via {}", r.cidr(), r.gateway))
                        .collect::<Vec<_>>()
                        .join(", ");
                    Done::Action(format!("Aggiunta {l}"), net::add_routes(&reqs))
                }
                Job::Delete(r) => Done::Action(
                    format!("Eliminazione {} via {}", r.cidr(), r.gateway_display()),
                    net::delete_route(&r),
                ),
                Job::SetMetric(i, m) => Done::Action(
                    format!("Metrica {} → {m}", i.name),
                    net::set_interface_metric(&i, m),
                ),
                Job::GatewayApply(r) => Done::Action(
                    format!("Gateway ZeroTier: configurazione ({})", r.network_ids.join(", ")),
                    net::gateway_apply(&r),
                ),
                Job::GatewayRemove => Done::Action("Gateway ZeroTier: rimozione".into(), net::gateway_remove()),
            };
            let _ = tx.send(done);
            ctx.request_repaint();
        });
    }

    fn poll(&mut self, ctx: &egui::Context) {
        let mut refresh = false;
        while let Ok(d) = self.rx.try_recv() {
            self.busy = false;
            match d {
                Done::Snapshot(Ok(s)) => {
                    self.ifaces = s.ifaces;
                    self.routes = s.routes;
                    self.gw_status = s.gateway;
                    self.init_gw_selection();
                    self.metric_edits.clear();
                    if !self.keep_status {
                        self.status = format!(
                            "Aggiornato: {} rotte, {} interfacce",
                            self.routes.len(),
                            self.ifaces.len()
                        );
                        self.status_err = false;
                    }
                    self.keep_status = false;
                    self.ensure_default_iface();
                }
                Done::Snapshot(Err(e)) => {
                    self.status = format!("Errore lettura: {e}");
                    self.status_err = true;
                    self.keep_status = false;
                }
                Done::Action(label, res) => {
                    if label.starts_with("Gateway") {
                        self.gw_output = Some(match &res {
                            Ok(m) => (true, m.clone()),
                            Err(e) => (false, e.clone()),
                        });
                    }
                    match res {
                        Ok(m) => {
                            self.status = format!("✔ {label}");
                            self.status_err = false;
                            self.log.push((true, format!("{label}\n{m}")));
                        }
                        Err(e) => {
                            self.status = format!("✖ {label}: {}", e.lines().last().unwrap_or(""));
                            self.status_err = true;
                            self.log.push((false, format!("{label}\n{e}")));
                        }
                    }
                    self.keep_status = true;
                    refresh = true;
                }
            }
        }
        if refresh {
            self.start(ctx, Job::Refresh);
        }
    }

    /// Interfaccia che sta nella stessa rete del gateway.
    fn iface_for_gateway(&self, gw: &str) -> Option<&IfaceInfo> {
        let g = model::parse_ipv4(gw)?;
        self.ifaces.iter().find(|i| i.contains(g))
    }

    fn ensure_default_iface(&mut self) {
        if self.ifaces.iter().any(|i| i.name == self.f_iface) {
            return;
        }
        if let Some(i) = self.iface_for_gateway(&self.f_gateway) {
            self.f_iface = i.name.clone();
        }
    }

    fn tag_text(r: &RouteInfo) -> RichText {
        if r.is_zerotier() {
            RichText::new("◆ ZeroTier").color(ZT_COLOR)
        } else {
            RichText::new("● locale").color(LOCAL_COLOR)
        }
    }

    fn metric_text(r: &RouteInfo) -> String {
        match (r.metric, r.if_metric) {
            (Some(m), Some(i)) => format!("{m}  (+{i} = {})", m + i),
            (Some(m), None) => m.to_string(),
            _ => "—".into(),
        }
    }

    // ------------------------------------------------------------ tab Rotte

    fn ui_routes(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Filtro:");
            ui.add(egui::TextEdit::singleline(&mut self.filter).desired_width(200.0));
            ui.checkbox(&mut self.only_interesting, "solo 192.168.x / ZeroTier");
        });
        let f = self.filter.to_lowercase();
        let rows: Vec<usize> = self
            .routes
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                (!self.only_interesting || r.dest.starts_with("192.168.") || r.is_zerotier())
                    && (f.is_empty()
                        || r.cidr().contains(&f)
                        || r.gateway.to_lowercase().contains(&f)
                        || r.if_name.to_lowercase().contains(&f))
            })
            .map(|(i, _)| i)
            .collect();

        // Esito tra rotte attive con lo stesso prefisso.
        let mut groups: HashMap<String, (u32, usize, usize)> = HashMap::new(); // min, quante col min, totale
        for r in self.routes.iter().filter(|r| r.active) {
            let m = r.effective_metric().unwrap_or(u32::MAX);
            let e = groups.entry(r.cidr()).or_insert((u32::MAX, 0, 0));
            e.2 += 1;
            if m < e.0 {
                e.0 = m;
                e.1 = 1;
            } else if m == e.0 {
                e.1 += 1;
            }
        }

        ui.label(RichText::new(format!("{} rotte mostrate su {}", rows.len(), self.routes.len())).weak());
        ui.separator();

        let mut to_delete: Option<usize> = None;
        egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
            egui::Grid::new("routes").striped(true).num_columns(8).spacing([16.0, 4.0]).show(ui, |ui| {
                for h in ["Rete (CIDR)", "Gateway", "Interfaccia", "Metrica (eff.)", "Persistente", "Esito", "Tipo", ""] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                for &i in &rows {
                    let r = &self.routes[i];
                    ui.monospace(r.cidr());
                    ui.monospace(r.gateway_display());
                    let ifl = RichText::new(&r.if_name);
                    ui.label(if r.is_zerotier() { ifl.color(ZT_COLOR) } else { ifl });
                    ui.monospace(Self::metric_text(r));
                    ui.label(match r.persistent {
                        Some(true) => "sì",
                        Some(false) => "no",
                        None => "?",
                    });
                    if !r.active {
                        ui.label(RichText::new("non attiva").weak());
                    } else {
                        let (min, nmin, tot) = groups.get(&r.cidr()).copied().unwrap_or((0, 1, 1));
                        if tot < 2 {
                            ui.label("");
                        } else if r.effective_metric().is_none() {
                            ui.label(RichText::new("?").color(WARN_COLOR));
                        } else if r.effective_metric() == Some(min) {
                            if nmin > 1 {
                                ui.label(RichText::new("⚠ pari").color(WARN_COLOR));
                            } else {
                                ui.label(RichText::new("★ vince").color(LOCAL_COLOR));
                            }
                        } else {
                            ui.label(RichText::new("perde").weak());
                        }
                    }
                    ui.label(Self::tag_text(r));
                    if ui.add_enabled(!self.busy, egui::Button::new("🗑 Elimina")).clicked() {
                        to_delete = Some(i);
                    }
                    ui.end_row();
                }
            });
        });
        if let Some(i) = to_delete {
            self.confirm_delete = Some(self.routes[i].clone());
        }
    }

    // ------------------------------------------------------------ tab Interfacce

    fn ui_ifaces(&mut self, ui: &mut egui::Ui, job: &mut Option<Job>) {
        if !net::METRICS_SUPPORTED {
            ui.label(
                RichText::new("macOS non usa metriche d'interfaccia: conta l'ordine dei servizi di rete (networksetup -listnetworkserviceorder / -ordernetworkservices). L'editor è disabilitato.")
                    .color(WARN_COLOR),
            );
            ui.separator();
        } else {
            ui.label(RichText::new("La metrica d'interfaccia si somma a quella di ogni rotta. Modificarla tocca TUTTE le rotte dell'interfaccia (compresa la default).").weak());
            ui.separator();
        }
        egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
            egui::Grid::new("ifaces").striped(true).num_columns(6).spacing([16.0, 4.0]).show(ui, |ui| {
                for h in ["Idx", "Nome", "Metrica", "Stato", "IPv4", "Modifica metrica"] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                for iface in &self.ifaces {
                    ui.monospace(iface.index.map(|i| i.to_string()).unwrap_or_else(|| "—".into()));
                    let n = RichText::new(if iface.is_zerotier() { format!("◆ {}", iface.name) } else { iface.name.clone() });
                    ui.label(if iface.is_zerotier() { n.color(ZT_COLOR) } else { n });
                    ui.monospace(iface.metric.map(|m| m.to_string()).unwrap_or_else(|| "—".into()));
                    ui.label(if iface.up {
                        RichText::new("● su").color(LOCAL_COLOR)
                    } else {
                        RichText::new("○ giù").weak()
                    });
                    ui.monospace(iface.ipv4.join(", "));
                    if net::METRICS_SUPPORTED && iface.metric.is_some() {
                        let cur = iface.metric.unwrap_or(0);
                        ui.horizontal(|ui| {
                            let v = self.metric_edits.entry(iface.name.clone()).or_insert(cur);
                            if ui.small_button("−1").clicked() && *v > 1 {
                                *v -= 1;
                            }
                            ui.add(egui::DragValue::new(v).range(1..=9999));
                            if ui.small_button("+1").clicked() && *v < 9999 {
                                *v += 1;
                            }
                            let v = *v;
                            if ui
                                .add_enabled(!self.busy && v != cur, egui::Button::new("Applica (admin)"))
                                .on_hover_text(net::preview_metric_command(iface, v))
                                .clicked()
                            {
                                *job = Some(Job::SetMetric(iface.clone(), v));
                            }
                        });
                    } else {
                        ui.label("");
                    }
                    ui.end_row();
                }
            });
        });
    }

    // ------------------------------------------------------------ tab Aggiungi

    fn form_requests(&self) -> Result<Vec<AddRouteRequest>, String> {
        let d = model::parse_ipv4(&self.f_dest).ok_or("Rete non valida")?;
        let p: u8 = self.f_prefix.trim().parse().map_err(|_| "Prefisso non valido")?;
        if p > 32 {
            return Err("Prefisso non valido (0–32)".into());
        }
        let metric: u32 = if net::METRICS_SUPPORTED {
            self.f_metric.trim().parse().map_err(|_| "Metrica non valida")?
        } else {
            0
        };
        let iface = self.ifaces.iter().find(|i| i.name == self.f_iface);
        if net::METRICS_SUPPORTED && iface.is_none() {
            return Err("Seleziona l'interfaccia di uscita".into());
        }
        let base = AddRouteRequest {
            dest: self.f_dest.trim().to_string(),
            prefix: p,
            gateway: self.f_gateway.trim().to_string(),
            metric,
            if_index: iface.and_then(|i| i.index),
            if_name: iface.map(|i| i.name.clone()).unwrap_or_default(),
            persistent: self.f_persistent,
        }
        .validated()?;
        if !self.f_split {
            return Ok(vec![base]);
        }
        let halves = model::split_halves(d, p).ok_or("Non si può dividere una /32")?;
        Ok(halves
            .iter()
            .map(|&(n, np)| AddRouteRequest {
                dest: model::format_ipv4(n),
                prefix: np,
                ..base.clone()
            })
            .collect())
    }

    fn ui_add(&mut self, ui: &mut egui::Ui, job: &mut Option<Job>) {
        for n in net::PLATFORM_NOTES {
            ui.label(RichText::new(format!("ℹ {n}")).color(if net::METRICS_SUPPORTED { Color32::GRAY } else { WARN_COLOR }));
        }
        ui.separator();

        let labels: Vec<(String, String)> = self.ifaces.iter().map(|i| (i.name.clone(), i.label())).collect();
        egui::Grid::new("addform").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
            ui.label("Rete:");
            ui.add(egui::TextEdit::singleline(&mut self.f_dest).desired_width(160.0));
            ui.end_row();
            ui.label("Prefisso:");
            ui.add(egui::TextEdit::singleline(&mut self.f_prefix).desired_width(50.0));
            ui.end_row();
            ui.label("Gateway:");
            ui.add(egui::TextEdit::singleline(&mut self.f_gateway).desired_width(160.0));
            ui.end_row();
            ui.label("Metrica:");
            ui.add_enabled(net::METRICS_SUPPORTED, egui::TextEdit::singleline(&mut self.f_metric).desired_width(60.0));
            ui.end_row();
            ui.label("Interfaccia:");
            let sel = labels
                .iter()
                .find(|(n, _)| *n == self.f_iface)
                .map(|(_, l)| l.clone())
                .unwrap_or_else(|| if net::METRICS_SUPPORTED { "(seleziona)".into() } else { "(automatica)".into() });
            egui::ComboBox::from_id_salt("iface").width(420.0).selected_text(sel).show_ui(ui, |ui| {
                for (n, l) in &labels {
                    ui.selectable_value(&mut self.f_iface, n.clone(), l);
                }
            });
            ui.end_row();
            ui.label("");
            ui.checkbox(&mut self.f_persistent, "Persistente (sopravvive al riavvio)");
            ui.end_row();
            ui.label("");
            ui.checkbox(&mut self.f_split, "Dividi in due metà (/24 → due /25): vince per prefisso, a prescindere dalla metrica");
            ui.end_row();
        });

        ui.separator();
        let reqs = self.form_requests();
        match &reqs {
            Ok(v) => {
                ui.label(RichText::new("Comando che verrà eseguito:").strong());
                let preview = v.iter().map(net::preview_add_command).collect::<Vec<_>>().join("\n");
                ui.add(
                    egui::TextEdit::multiline(&mut preview.as_str())
                        .code_editor()
                        .desired_rows(2)
                        .desired_width(f32::INFINITY),
                );
                if let Some((n, p)) = v.first().and_then(|r| Some((model::parse_ipv4(&r.dest)?, r.prefix))) {
                    let probe = model::probe_ip(n, p);
                    if let Some(w) = model::winner_for(&self.routes, probe) {
                        let r = &self.routes[w.winner];
                        ui.horizontal(|ui| {
                            ui.label(format!(
                                "Oggi per {} vince {} via {} ({})",
                                model::format_ipv4(probe),
                                r.cidr(),
                                r.gateway_display(),
                                r.if_name
                            ));
                            ui.label(Self::tag_text(r));
                        });
                    }
                }
            }
            Err(e) => {
                ui.label(RichText::new(format!("✖ {e}")).color(ERR_COLOR));
            }
        }
        ui.add_space(6.0);
        if ui
            .add_enabled(reqs.is_ok() && !self.busy, egui::Button::new(RichText::new("➕ Aggiungi (admin)").strong()))
            .clicked()
        {
            if let Ok(v) = reqs {
                *job = Some(Job::Add(v));
            }
        }
    }

    // ------------------------------------------------------------ tab Chi vince

    fn show_winner(&self, ui: &mut egui::Ui, target: u32) {
        let Some(w) = model::winner_for(&self.routes, target) else {
            ui.label(RichText::new("Nessuna rotta corrispondente (neanche la default).").color(ERR_COLOR));
            return;
        };
        let r = &self.routes[w.winner];
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("Vince: {} via {} su {}", r.cidr(), r.gateway_display(), r.if_name)).strong().size(16.0));
            ui.label(Self::tag_text(r).size(16.0));
        });
        ui.label(format!(
            "Prefisso vincente /{}, metrica effettiva {}",
            w.best_prefix,
            r.effective_metric().map(|m| m.to_string()).unwrap_or_else(|| "n/d".into())
        ));
        if w.candidates.len() > 1 && !w.metrics_known {
            ui.label(RichText::new("⚠ Più rotte con lo stesso prefisso e metriche non note: l'esito non è deducibile. Usa una rotta più specifica.").color(WARN_COLOR));
        } else if w.tie {
            ui.label(RichText::new("⚠ PAREGGIO di metrica: esito non deterministico. Abbassa la metrica della rotta giusta o rendila più specifica.").color(WARN_COLOR));
        }
        if w.candidates.len() > 1 {
            ui.add_space(4.0);
            egui::Grid::new("cands").striped(true).num_columns(5).spacing([16.0, 4.0]).show(ui, |ui| {
                for h in ["", "Rete", "Gateway", "Interfaccia", "Metrica (eff.)"] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                for &i in &w.candidates {
                    let c = &self.routes[i];
                    ui.label(if i == w.winner { "★" } else { "" });
                    ui.monospace(c.cidr());
                    ui.monospace(c.gateway_display());
                    ui.label(Self::tag_text(c));
                    ui.monospace(Self::metric_text(c));
                    ui.end_row();
                }
            });
        }
    }

    fn fix_requests(&self, net_: u32, prefix: u8, gw: &str, iface: Option<&IfaceInfo>) -> Vec<AddRouteRequest> {
        let base = AddRouteRequest {
            dest: model::format_ipv4(net_),
            prefix,
            gateway: gw.to_string(),
            metric: 1,
            if_index: iface.and_then(|i| i.index),
            if_name: iface.map(|i| i.name.clone()).unwrap_or_default(),
            persistent: true,
        };
        if self.fix_split {
            if let Some(h) = model::split_halves(net_, prefix) {
                return h
                    .iter()
                    .map(|&(n, p)| AddRouteRequest { dest: model::format_ipv4(n), prefix: p, ..base.clone() })
                    .collect();
            }
        }
        vec![base]
    }

    fn ui_winner(&mut self, ui: &mut egui::Ui, job: &mut Option<Job>) {
        ui.horizontal(|ui| {
            ui.label("Indirizzo IP:");
            ui.add(egui::TextEdit::singleline(&mut self.check_ip).desired_width(160.0));
        });
        ui.add_space(4.0);
        match model::parse_ipv4(&self.check_ip) {
            Some(t) => self.show_winner(ui, t),
            None => {
                ui.label(RichText::new("Inserisci un IPv4 valido").weak());
            }
        }

        ui.add_space(10.0);
        ui.separator();
        ui.heading("Subnet da far vincere in locale");
        ui.horizontal(|ui| {
            ui.label("Gateway locale:");
            ui.add(egui::TextEdit::singleline(&mut self.targets_gw).desired_width(140.0));
            ui.checkbox(&mut self.fix_split, "correggi con split /25 (vince per prefisso)");
        });
        ui.add(egui::TextEdit::multiline(&mut self.targets).desired_rows(1).desired_width(f32::INFINITY));

        let gw = self.targets_gw.trim().to_string();
        let gw_ok = model::parse_ipv4(&gw).is_some();
        let lan = self.iface_for_gateway(&gw).cloned();
        if !gw_ok {
            ui.label(RichText::new("Gateway non valido").color(ERR_COLOR));
        } else if net::METRICS_SUPPORTED && lan.is_none() {
            ui.label(RichText::new(format!("Nessuna interfaccia attiva nella rete di {gw}: la correzione non è possibile da questa macchina.")).color(ERR_COLOR));
        } else if let Some(l) = &lan {
            ui.label(RichText::new(format!("Interfaccia locale: {}", l.label())).weak());
        }

        let targets: Vec<(u32, u8)> = self
            .targets
            .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
            .filter(|s| !s.is_empty())
            .filter_map(model::parse_cidr)
            .map(|(a, p)| (a & model::mask_from_prefix(p), p))
            .collect();

        let can_fix = gw_ok && (lan.is_some() || !net::METRICS_SUPPORTED) && !self.busy;
        let mut all_fixes: Vec<AddRouteRequest> = Vec::new();
        ui.add_space(4.0);
        egui::Grid::new("targets").striped(true).num_columns(6).spacing([16.0, 4.0]).show(ui, |ui| {
            for h in ["Subnet", "Sonda", "Vince ora", "Via", "Esito", ""] {
                ui.label(RichText::new(h).strong());
            }
            ui.end_row();
            for &(n, p) in &targets {
                let probe = model::probe_ip(n, p);
                ui.monospace(format!("{}/{}", model::format_ipv4(n), p));
                ui.monospace(model::format_ipv4(probe));
                let w = model::winner_for(&self.routes, probe);
                let ok = match &w {
                    Some(w) => {
                        let r = &self.routes[w.winner];
                        ui.monospace(r.cidr());
                        ui.label(format!("{} ({})", r.gateway_display(), r.if_name));
                        let good = !r.is_zerotier() && r.gateway == gw && !w.tie;
                        if good {
                            ui.label(RichText::new("✔ locale").color(LOCAL_COLOR));
                        } else if w.tie {
                            ui.label(RichText::new("⚠ pareggio").color(WARN_COLOR));
                        } else if r.is_zerotier() {
                            ui.label(RichText::new("✖ ZeroTier").color(ZT_COLOR));
                        } else {
                            ui.label(RichText::new("✖ altra via").color(ERR_COLOR));
                        }
                        good
                    }
                    None => {
                        ui.label("—");
                        ui.label("—");
                        ui.label(RichText::new("nessuna rotta").color(ERR_COLOR));
                        false
                    }
                };
                if !ok {
                    let fx = self.fix_requests(n, p, &gw, lan.as_ref());
                    let preview = fx.iter().map(net::preview_add_command).collect::<Vec<_>>().join("\n");
                    if ui.add_enabled(can_fix, egui::Button::new("Correggi (admin)")).on_hover_text(preview).clicked() {
                        *job = Some(Job::Add(fx.clone()));
                    }
                    all_fixes.extend(fx);
                } else {
                    ui.label("");
                }
                ui.end_row();
            }
        });
        ui.add_space(6.0);
        if !all_fixes.is_empty() {
            let preview = all_fixes.iter().map(net::preview_add_command).collect::<Vec<_>>().join("\n");
            if ui
                .add_enabled(can_fix, egui::Button::new(RichText::new(format!("🛠 Correggi tutte ({} rotte, una sola richiesta admin)", all_fixes.len())).strong()))
                .on_hover_text(preview)
                .clicked()
            {
                *job = Some(Job::Add(all_fixes));
            }
        } else if !targets.is_empty() {
            ui.label(RichText::new("✔ Tutte le subnet passano già dalla via locale.").color(LOCAL_COLOR));
        }
        ui.add_space(6.0);
        ui.label(RichText::new("Ricorda: il firewall locale deve instradare e permettere il traffico inter-subnet, e il ritorno deve seguire la stessa via (no routing asimmetrico). Verifica con: tracert -d -h 3 <ip>").weak());
    }

    // ------------------------------------------------------------ tab Gateway ZeroTier

    /// Alla prima lettura seleziona le reti già servite, altrimenti tutte quelle presenti.
    fn init_gw_selection(&mut self) {
        if self.gw_sel_init {
            return;
        }
        let ids: Vec<String> = self.ifaces.iter().filter_map(|i| i.zt_network_id()).collect();
        if ids.is_empty() {
            return;
        }
        let served: Vec<String> = self
            .gw_status
            .as_ref()
            .map(|s| s.served.iter().filter_map(|a| IfaceInfo { name: a.clone(), ..Default::default() }.zt_network_id()).collect())
            .unwrap_or_default();
        self.gw_sel = if served.is_empty() { ids.into_iter().collect() } else { served.into_iter().collect() };
        self.gw_sel_init = true;
    }

    /// Scheda LAN automatica: quella della rotta di default (non ZeroTier) con metrica più bassa.
    fn auto_lan_iface(&self) -> Option<&IfaceInfo> {
        let r = self
            .routes
            .iter()
            .filter(|r| r.active && r.prefix == 0 && !r.is_zerotier())
            .min_by_key(|r| r.effective_metric().unwrap_or(u32::MAX))?;
        self.ifaces.iter().find(|i| i.index == r.if_index && r.if_index.is_some())
    }

    fn gw_request(&self) -> GatewayRequest {
        let mut ids: Vec<String> = self
            .ifaces
            .iter()
            .filter_map(|i| i.zt_network_id())
            .filter(|id| self.gw_sel.contains(id))
            .collect();
        for j in self.gw_join.split(|c: char| c == ',' || c == ';' || c.is_whitespace()).filter(|s| !s.is_empty()) {
            let j = j.to_ascii_lowercase();
            if !ids.contains(&j) {
                ids.push(j);
            }
        }
        GatewayRequest {
            network_ids: ids,
            physical: (!self.gw_phy.is_empty()).then(|| self.gw_phy.clone()),
            no_nat: self.gw_nonat,
        }
    }

    fn ui_gateway(&mut self, ui: &mut egui::Ui, job: &mut Option<Job>) {
        if !net::GATEWAY_SUPPORTED {
            ui.label(RichText::new("Il gateway ZeroTier → LAN per ora è disponibile solo su Windows.").color(WARN_COLOR));
            return;
        }
        ui.label(
            RichText::new("Questo PC fa da router: i membri delle reti ZeroTier scelte raggiungono la LAN del PC (come ip_forward + MASQUERADE su Linux).")
                .weak(),
        );
        ui.separator();

        // --- stato
        ui.heading("Stato attuale");
        let st = self.gw_status.clone().unwrap_or_default();
        let yes_no = |b: bool| if b { RichText::new("sì").color(LOCAL_COLOR) } else { RichText::new("no").weak() };
        let auto_lan = self.auto_lan_iface().cloned();
        let lan_name = if self.gw_phy.is_empty() { auto_lan.as_ref().map(|i| i.name.clone()).unwrap_or_default() } else { self.gw_phy.clone() };
        egui::Grid::new("gwstatus").num_columns(2).spacing([16.0, 4.0]).show(ui, |ui| {
            ui.label("Gateway configurato:");
            ui.label(yes_no(st.installed));
            ui.end_row();
            ui.label("IPEnableRouter (registro):");
            ui.label(yes_no(st.ip_router));
            ui.end_row();
            ui.label("Attività all'avvio:");
            ui.label(yes_no(st.task));
            ui.end_row();
            ui.label("NAT:");
            if st.nats.is_empty() {
                ui.label(RichText::new("nessuno").weak());
            } else {
                ui.monospace(st.nats.iter().map(|(n, p)| format!("{n}  {p}")).collect::<Vec<_>>().join("\n"));
            }
            ui.end_row();
            ui.label("Reti servite:");
            ui.label(if st.served.is_empty() { "—".to_string() } else { st.served.join(", ") });
            ui.end_row();
            for (k, i) in self.ifaces.iter().filter(|i| i.is_zerotier() || i.name == lan_name).enumerate() {
                ui.label(if k == 0 { "Inoltro IP per scheda:" } else { "" });
                let f = match i.forwarding {
                    Some(true) => RichText::new("attivo").color(LOCAL_COLOR),
                    Some(false) => RichText::new("spento").weak(),
                    None => RichText::new("?").weak(),
                };
                ui.horizontal(|ui| {
                    ui.label(&i.name);
                    ui.label(f);
                });
                ui.end_row();
            }
        });

        ui.add_space(6.0);
        ui.separator();

        // --- configurazione
        ui.heading("Configura");
        let zt: Vec<IfaceInfo> = self.ifaces.iter().filter(|i| i.zt_network_id().is_some()).cloned().collect();
        if zt.is_empty() {
            ui.label(RichText::new("Nessuna rete ZeroTier su questo PC: indica un ID qui sotto per unirti (o installa ZeroTier: lo script lo installa con winget).").color(WARN_COLOR));
        } else {
            ui.label("Reti ZeroTier per cui fare da gateway:");
            for i in &zt {
                let id = i.zt_network_id().unwrap_or_default();
                let sub = i.first_subnet().map(|(ip, s)| format!("{ip}  (rete {s})")).unwrap_or_else(|| "senza IP".into());
                let mut on = self.gw_sel.contains(&id);
                let txt = format!("{id}   {sub}{}", if i.up { "" } else { "   — non connessa" });
                if ui.checkbox(&mut on, RichText::new(txt).monospace()).changed() {
                    if on {
                        self.gw_sel.insert(id);
                    } else {
                        self.gw_sel.remove(&id);
                    }
                }
            }
            ui.horizontal(|ui| {
                if ui.small_button("Tutte").clicked() {
                    self.gw_sel = zt.iter().filter_map(|i| i.zt_network_id()).collect();
                }
                if ui.small_button("Nessuna").clicked() {
                    self.gw_sel.clear();
                }
            });
        }
        let labels: Vec<String> = self
            .ifaces
            .iter()
            .filter(|i| !i.is_zerotier() && !i.ipv4.is_empty() && !i.name.starts_with("Loopback"))
            .map(|i| i.name.clone())
            .collect();
        egui::Grid::new("gwform").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
            ui.label("Unisciti anche a:");
            ui.add(egui::TextEdit::singleline(&mut self.gw_join).hint_text("ID rete (16 caratteri), facoltativo").desired_width(260.0));
            ui.end_row();
            ui.label("Scheda LAN:");
            let auto_txt = format!("(automatica: {})", auto_lan.as_ref().map(|i| i.name.as_str()).unwrap_or("?"));
            let sel = if self.gw_phy.is_empty() { auto_txt.clone() } else { self.gw_phy.clone() };
            egui::ComboBox::from_id_salt("gwphy").width(320.0).selected_text(sel).show_ui(ui, |ui| {
                ui.selectable_value(&mut self.gw_phy, String::new(), auto_txt);
                for l in &labels {
                    ui.selectable_value(&mut self.gw_phy, l.clone(), l);
                }
            });
            ui.end_row();
            ui.label("");
            ui.checkbox(&mut self.gw_nonat, "Senza NAT (serve una rotta di ritorno sul router/firewall LAN)");
            ui.end_row();
        });

        let req = self.gw_request();
        let valid = req.validate();
        ui.add_space(4.0);
        match &valid {
            Ok(()) => {
                ui.label(RichText::new("Verrà eseguito (elevato):").strong());
                let p = net::preview_gateway_command(&req);
                ui.add(egui::TextEdit::singleline(&mut p.as_str()).code_editor().desired_width(f32::INFINITY));
                let lan = self.ifaces.iter().find(|i| i.name == lan_name).and_then(|i| i.first_subnet());
                if let Some((_, lan_sub)) = lan {
                    ui.label(RichText::new("Poi aggiungi in ZeroTier Central / ztncui, in ogni rete, la Managed Route:").strong());
                    for id in &req.network_ids {
                        let ip = zt
                            .iter()
                            .find(|i| i.zt_network_id().as_deref() == Some(id.as_str()))
                            .and_then(|i| i.first_subnet())
                            .map(|(ip, _)| ip)
                            .unwrap_or_else(|| "<IP assegnato dopo il join>".into());
                        ui.monospace(format!("   rete {id}:   {lan_sub}   via   {ip}"));
                    }
                }
            }
            Err(e) => {
                ui.label(RichText::new(format!("✖ {e}")).color(ERR_COLOR));
            }
        }
        if req.network_ids.len() > 1 && !self.gw_nonat {
            ui.label(RichText::new("ℹ Il NAT viene creato uno per rete: alcune versioni di Windows 10/11 ne accettano uno solo. In quel caso, per le reti in più, l'esito lo segnala e propone la rotta di ritorno sul firewall (Windows Server usa RRAS).").color(Color32::GRAY));
        }
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if ui
                .add_enabled(valid.is_ok() && !self.busy, egui::Button::new(RichText::new("🌐 Configura gateway (admin)").strong()))
                .clicked()
            {
                *job = Some(Job::GatewayApply(req.clone()));
            }
            if ui
                .add_enabled(!self.busy && (st.installed || st.ip_router || !st.nats.is_empty()), egui::Button::new(RichText::new("Rimuovi gateway (admin)").color(ERR_COLOR)))
                .clicked()
            {
                self.gw_confirm_remove = true;
            }
        });

        if let Some((ok, out)) = &self.gw_output {
            ui.add_space(8.0);
            ui.label(RichText::new(if *ok { "Esito ultima operazione:" } else { "Esito ultima operazione (con errori):" }).strong());
            egui::ScrollArea::vertical().id_salt("gwout").max_height(260.0).show(ui, |ui| {
                for l in out.lines() {
                    let t = RichText::new(l).monospace();
                    let t = if l.contains("[X]") {
                        t.color(ERR_COLOR)
                    } else if l.contains("[!]") {
                        t.color(WARN_COLOR)
                    } else if l.contains("[OK]") {
                        t.color(LOCAL_COLOR)
                    } else {
                        t
                    };
                    ui.label(t);
                }
            });
        }
    }

    fn ui_confirm_gw_remove(&mut self, ctx: &egui::Context, job: &mut Option<Job>) {
        if !self.gw_confirm_remove {
            return;
        }
        let mut decided: Option<bool> = None;
        egui::Window::new("Rimuovere il gateway ZeroTier?")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label("Verranno annullate solo le modifiche fatte dallo script: NAT ZTGateway*, inoltro sulle schede che aveva acceso, IPEnableRouter al valore precedente, attività all'avvio.");
                ui.label(RichText::new("I membri ZeroTier non raggiungeranno più la LAN tramite questo PC.").color(WARN_COLOR));
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button(RichText::new("Rimuovi (admin)").color(ERR_COLOR)).clicked() {
                        decided = Some(true);
                    }
                    if ui.button("Annulla").clicked() {
                        decided = Some(false);
                    }
                });
            });
        match decided {
            Some(true) => {
                *job = Some(Job::GatewayRemove);
                self.gw_confirm_remove = false;
            }
            Some(false) => self.gw_confirm_remove = false,
            None => {}
        }
    }

    // ------------------------------------------------------------ conferma eliminazione

    fn ui_confirm_delete(&mut self, ctx: &egui::Context, job: &mut Option<Job>) {
        let Some(r) = self.confirm_delete.clone() else { return };
        let mut decided: Option<bool> = None;
        egui::Window::new("Conferma eliminazione")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(format!("Eliminare la rotta {} via {} su {}?", r.cidr(), r.gateway_display(), r.if_name));
                if r.prefix == 0 {
                    ui.label(RichText::new("⚠ È la rotta di DEFAULT: perderai la connettività verso Internet!").color(ERR_COLOR).strong());
                }
                ui.add_space(4.0);
                let p = net::preview_delete_command(&r);
                ui.add(egui::TextEdit::multiline(&mut p.as_str()).code_editor().desired_rows(2).desired_width(560.0));
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button(RichText::new("🗑 Elimina (admin)").color(ERR_COLOR)).clicked() {
                        decided = Some(true);
                    }
                    if ui.button("Annulla").clicked() {
                        decided = Some(false);
                    }
                });
            });
        match decided {
            Some(true) => {
                *job = Some(Job::Delete(r));
                self.confirm_delete = None;
            }
            Some(false) => self.confirm_delete = None,
            None => {}
        }
    }
}

impl eframe::App for NetApp {
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        save_defaults(self.targets_gw.trim(), self.targets.trim());
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll(ctx);
        let mut job: Option<Job> = None;

        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.heading("NetRoute Manager");
                ui.label(RichText::new(concat!("v", env!("CARGO_PKG_VERSION"))).weak());
                ui.label(RichText::new(format!("· {}", net::PLATFORM)).weak());
                ui.separator();
                if ui.add_enabled(!self.busy, egui::Button::new("🔄 Aggiorna")).clicked() {
                    job = Some(Job::Refresh);
                }
                if self.busy {
                    ui.spinner();
                }
                ui.separator();
                ui.selectable_value(&mut self.tab, Tab::Winner, "🏁 Chi vince?");
                ui.selectable_value(&mut self.tab, Tab::Routes, "🗺 Rotte");
                ui.selectable_value(&mut self.tab, Tab::Ifaces, "🔌 Interfacce");
                ui.selectable_value(&mut self.tab, Tab::Add, "➕ Aggiungi rotta");
                ui.selectable_value(&mut self.tab, Tab::Gateway, "🌐 Gateway ZeroTier");
            });
            ui.add_space(4.0);
        });

        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.add_space(3.0);
            let t = RichText::new(&self.status);
            ui.label(if self.status_err { t.color(ERR_COLOR) } else { t });
            if !self.log.is_empty() {
                egui::CollapsingHeader::new(format!("Registro operazioni ({})", self.log.len()))
                    .id_salt("log")
                    .show(ui, |ui| {
                        egui::ScrollArea::vertical().max_height(140.0).stick_to_bottom(true).show(ui, |ui| {
                            for (ok, l) in &self.log {
                                let t = RichText::new(l).monospace();
                                ui.label(if *ok { t } else { t.color(ERR_COLOR) });
                                ui.separator();
                            }
                        });
                    });
            }
            ui.add_space(3.0);
        });

        egui::CentralPanel::default().show(ctx, |ui| match self.tab {
            Tab::Routes => self.ui_routes(ui),
            Tab::Ifaces => self.ui_ifaces(ui, &mut job),
            Tab::Add => self.ui_add(ui, &mut job),
            Tab::Winner => {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| self.ui_winner(ui, &mut job));
            }
            Tab::Gateway => {
                egui::ScrollArea::vertical().id_salt("gwtab").auto_shrink([false, false]).show(ui, |ui| self.ui_gateway(ui, &mut job));
            }
        });

        self.ui_confirm_delete(ctx, &mut job);
        self.ui_confirm_gw_remove(ctx, &mut job);
        if let Some(j) = job {
            self.start(ctx, j);
        }
    }
}

/// Carattere di sistema più leggibile del default di egui (Segoe UI / Helvetica),
/// mantenendo i font di egui come riserva per simboli ed emoji.
fn setup_fonts(ctx: &egui::Context) {
    use egui::{FontData, FontFamily, FontId, TextStyle};
    let candidates: &[(&str, &str)] = if cfg!(windows) {
        &[("ui", r"C:\Windows\Fonts\segoeui.ttf"), ("ui-bold", r"C:\Windows\Fonts\segoeuisb.ttf"), ("sym", r"C:\Windows\Fonts\seguisym.ttf"), ("mono", r"C:\Windows\Fonts\consola.ttf")]
    } else {
        &[
            ("ui", "/System/Library/Fonts/Supplemental/Arial.ttf"),
            ("ui", "/Library/Fonts/Arial.ttf"),
            ("mono", "/System/Library/Fonts/Supplemental/Courier New.ttf"),
        ]
    };
    let mut fonts = egui::FontDefinitions::default();
    let mut loaded = Vec::new();
    for (key, path) in candidates {
        if loaded.contains(key) {
            continue;
        }
        if let Ok(bytes) = std::fs::read(path) {
            fonts.font_data.insert((*key).to_string(), FontData::from_owned(bytes));
            loaded.push(*key);
        }
    }
    if loaded.contains(&"ui") {
        fonts.families.get_mut(&FontFamily::Proportional).unwrap().insert(0, "ui".into());
    }
    if loaded.contains(&"sym") {
        fonts.families.get_mut(&FontFamily::Proportional).unwrap().insert(1, "sym".into());
    }
    if loaded.contains(&"mono") {
        fonts.families.get_mut(&FontFamily::Monospace).unwrap().insert(0, "mono".into());
    }
    if loaded.contains(&"ui-bold") {
        let mut fam = vec!["ui-bold".to_string()];
        fam.extend(fonts.families[&FontFamily::Proportional].iter().skip(1).cloned());
        fonts.families.insert(FontFamily::Name("bold".into()), fam);
    }
    ctx.set_fonts(fonts);

    let has_bold = loaded.contains(&"ui-bold");
    ctx.style_mut(|s| {
        s.text_styles = [
            (TextStyle::Small, FontId::proportional(12.0)),
            (TextStyle::Body, FontId::proportional(14.5)),
            (TextStyle::Button, FontId::proportional(14.5)),
            (TextStyle::Monospace, FontId::monospace(13.5)),
            (
                TextStyle::Heading,
                if has_bold { FontId::new(19.0, FontFamily::Name("bold".into())) } else { FontId::proportional(19.0) },
            ),
        ]
        .into();
        s.spacing.item_spacing.y = 5.0;
    });
}
