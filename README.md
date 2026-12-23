<p align="center"><img src="assets/icon-256.png" width="128" alt="NetRoute Manager"></p>

# NetRoute Manager

Utility GUI (Rust + egui) per Windows e macOS: mostra rotte e metriche, dice **quale rotta vince** verso un IP (locale o ZeroTier) e aggiunge/rimuove rotte persistenti con la metrica giusta. Chiede l'elevazione (UAC / password admin) solo per le scritture.

## Tab
- **Chi vince?**: dato un IP mostra la rotta vincente, se è locale o ZeroTier, e avvisa in caso di pareggio. Sotto c'è l'elenco *Subnet da far vincere in locale* con i pulsanti **Correggi** e **Correggi tutte**: una sola richiesta admin per tutte le rotte.
- **Rotte**: la tabella completa, con filtro, colonna Persistente, esito tra rotte con lo stesso prefisso (vince / perde / pari) ed eliminazione con conferma.
- **Interfacce**: indice, metrica, stato e IPv4. Su Windows la metrica si può modificare.
- **Aggiungi rotta**: un form che mostra in anteprima il comando esatto che verrà eseguito. Opzione *split /24 → due /25*.
- **Gateway ZeroTier** (Windows): fa da router fra le reti ZeroTier e la LAN del PC, come `ip_forward` + `MASQUERADE` su Linux. Mostra lo stato: inoltro per scheda, IPEnableRouter, NAT, attività all'avvio e reti servite. Le reti si scelgono con caselle di spunta, tutte selezionate di default. C'è anche un campo per unirsi a una nuova rete, la scelta della scheda LAN e l'opzione *Senza NAT*. L'app elenca le Managed Route da aggiungere in ZeroTier Central o ztncui. **Configura** e **Rimuovi** eseguono, elevato, lo stesso `extras/zt-gateway.ps1` incluso nell'exe, e mostrano il suo output completo. L'opzione di avvio `--gateway` apre direttamente questa tab.

## Note per piattaforma
- **Windows**: la metrica effettiva è metrica interfaccia + metrica rotta. Una rotta persistente viene creata con `New-NetRoute` senza `-PolicyStore`, così finisce sia in ActiveStore sia in PersistentStore: è attiva subito e resta dopo il riavvio. Con solo `-PolicyStore PersistentStore` diventerebbe attiva solo dopo il riavvio. L'esito reale dei comandi elevati si legge in *Registro operazioni*.
- **macOS**: non ci sono metriche, conta il prefisso. Una /24 uguale a quella di ZeroTier viene rifiutata (`File exists`), quindi va usato lo split /25. La persistenza passa da un LaunchDaemon (`/Library/LaunchDaemons/com.netroute.manager.routes.plist`), che al boot aspetta che il gateway sia raggiungibile.

## Build
```powershell
cargo build --release          # target\release\netroute-manager.exe
cargo test                     # logica "chi vince", parsing
cargo test -- --ignored --nocapture   # lettura reale di rotte e interfacce (Windows)
```
```bash
cargo install cargo-bundle
cargo bundle --release         # target/release/bundle/osx/NetRoute Manager.app
```

## Extra
`extras/zt-gateway.ps1` trasforma un PC Windows in gateway ZeroTier → LAN: inoltro IP, NAT WinNAT (oppure RRAS su Server) e persistenza tramite un'attività pianificata all'avvio. Opzioni `-Status` e `-Remove`.

Autore: Antonino Miccio

## Impostazioni locali

Gateway locale, subnet e preferenze non sono scritti nel programma: stanno in un file sul PC, che l'app aggiorna quando cambi le impostazioni o la chiudi:

- Windows: `%APPDATA%\NetRoute\defaults.txt`
- macOS: `~/Library/Application Support/NetRoute/defaults.txt`

```
gateway=10.0.0.1
subnets=10.10.1.0/24, 10.10.2.0/24
theme=system
zoom=1.00
auto_refresh=1
refresh_secs=15
```
