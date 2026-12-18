<#
.SYNOPSIS
  Trasforma un PC Windows in gateway ZeroTier -> LAN (equivalente Windows di:
  ip_forward=1 + iptables MASQUERADE + FORWARD + iptables-persistent).

.DESCRIPTION
  - (opz.) installa ZeroTier con winget e fa il join alla rete
  - abilita l'inoltro IP sulla scheda fisica e sulla scheda ZeroTier (+ IPEnableRouter)
  - configura il NAT (MASQUERADE) dei client ZeroTier verso la LAN:
      * Windows 10/11 e Server: WinNAT (New-NetNat)
      * se WinNAT non e' disponibile su Windows Server: RRAS NAT
  - registra un'attivita' all'avvio che riapplica l'inoltro (sopravvive a riavvii
    e al ricrearsi della scheda ZeroTier)

  Uso (PowerShell come amministratore, o doppio clic: si auto-eleva):
    powershell -ExecutionPolicy Bypass -File .\zt-gateway.ps1
    powershell -ExecutionPolicy Bypass -File .\zt-gateway.ps1 -NetworkId 1234567890abcdef
    powershell -ExecutionPolicy Bypass -File .\zt-gateway.ps1 -Status
    powershell -ExecutionPolicy Bypass -File .\zt-gateway.ps1 -Remove

  Dopo: in ZeroTier Central (o ztncui) aggiungi la Managed Route
    <subnet LAN>  via  <IP ZeroTier di questo PC>
  e autorizza il membro.

  Autore: Antonino Miccio
#>
[CmdletBinding()]
param(
    [string]$NetworkId,          # rete ZeroTier a cui unirsi (facoltativo)
    [string]$PhysicalInterface,  # alias della scheda LAN (default: quella con la rotta di default)
    [string]$ZeroTierInterface,  # alias della scheda ZeroTier (default: rilevata)
    [switch]$NoNat,              # solo inoltro, senza NAT (serve una rotta di ritorno sul router LAN)
    [switch]$Status,
    [switch]$Remove,
    [switch]$Apply               # uso interno: riapplica l'inoltro all'avvio (attivita' pianificata)
)

$ErrorActionPreference = 'Stop'
$NatName  = 'ZTGateway'
$TaskName = 'ZeroTier Gateway - inoltro IP'
$InstallDir = Join-Path $env:ProgramData 'ZTGateway'
$ConfigFile = Join-Path $InstallDir 'config.json'

function Say($m, $c = 'Gray') { Write-Host $m -ForegroundColor $c }
function Ok($m)   { Say "  [OK] $m" Green }
function Warn($m) { Say "  [!]  $m" Yellow }
function Fail($m) { Say "  [X]  $m" Red }

# ------------------------------------------------------------------ elevazione
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    if ($PSCommandPath) {
        $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-NoExit', '-File', "`"$PSCommandPath`"")
        foreach ($k in $PSBoundParameters.Keys) {
            $v = $PSBoundParameters[$k]
            if ($v -is [switch]) { if ($v) { $a += "-$k" } } else { $a += "-$k"; $a += "`"$v`"" }
        }
        Start-Process powershell.exe -Verb RunAs -ArgumentList $a
        exit
    }
    Fail 'Serve una PowerShell avviata come amministratore.'
    exit 1
}

# ------------------------------------------------------------------ rilevamento
function Get-ZtCli {
    foreach ($p in @("${env:ProgramFiles(x86)}\ZeroTier\One\zerotier-cli.bat",
                     "$env:ProgramFiles\ZeroTier\One\zerotier-cli.bat",
                     "$env:ProgramData\ZeroTier\One\zerotier-one_x64.exe")) {
        if (Test-Path $p) { return $p }
    }
    return $null
}

function Invoke-Zt([string[]]$zargs) {
    $cli = Get-ZtCli
    if (-not $cli) { return $null }
    if ($cli -like '*.exe') { & $cli -q @zargs } else { & $cli @zargs }
}

function Get-PhysicalIf {
    if ($PhysicalInterface) { return Get-NetIPInterface -AddressFamily IPv4 -InterfaceAlias $PhysicalInterface }
    $def = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Where-Object { $_.InterfaceAlias -notlike 'ZeroTier*' } |
        Sort-Object { $_.RouteMetric + (Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4).InterfaceMetric } |
        Select-Object -First 1
    if (-not $def) { throw 'Nessuna rotta di default su una scheda fisica: specifica -PhysicalInterface.' }
    Get-NetIPInterface -AddressFamily IPv4 -InterfaceIndex $def.InterfaceIndex
}

function Get-ZtIfs {
    if ($ZeroTierInterface) { return @(Get-NetIPInterface -AddressFamily IPv4 -InterfaceAlias $ZeroTierInterface) }
    @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.InterfaceAlias -like 'ZeroTier*' -and $_.ConnectionState -eq 'Connected' })
}

function Get-Prefix($ifIndex) {
    $ip = Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $ifIndex -ErrorAction SilentlyContinue |
        Where-Object { $_.PrefixOrigin -ne 'WellKnown' } | Select-Object -First 1
    if (-not $ip) { return $null }
    $bytes = ([Net.IPAddress]$ip.IPAddress).GetAddressBytes()
    [Array]::Reverse($bytes)
    $v = [BitConverter]::ToUInt32($bytes, 0)
    $mask = [uint32]([math]::Pow(2, 32) - [math]::Pow(2, 32 - $ip.PrefixLength))
    $n = [BitConverter]::GetBytes([uint32]($v -band $mask)); [Array]::Reverse($n)
    [pscustomobject]@{ IP = $ip.IPAddress; Prefix = "$(([Net.IPAddress]$n).ToString())/$($ip.PrefixLength)" }
}

function Set-Forwarding($ifs, [string]$state) {
    foreach ($i in $ifs) {
        Set-NetIPInterface -InterfaceIndex $i.InterfaceIndex -AddressFamily IPv4 -Forwarding $state
        Ok "Inoltro $state su '$($i.InterfaceAlias)'"
    }
}

function Show-Status {
    Say "`n== Stato gateway ZeroTier ==" Cyan
    $r = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters').IPEnableRouter
    Say ("  IPEnableRouter (registro): " + $(if ($r -eq 1) { 'attivo' } else { 'non attivo' }))
    Get-NetIPInterface -AddressFamily IPv4 | Where-Object { $_.Forwarding -eq 'Enabled' } |
        ForEach-Object { Say "  Inoltro attivo su: $($_.InterfaceAlias)" }
    $nat = Get-NetNat -ErrorAction SilentlyContinue
    if ($nat) { $nat | ForEach-Object { Say "  WinNAT '$($_.Name)': $($_.InternalIPInterfaceAddressPrefix)" } } else { Say '  WinNAT: nessuno' }
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) { Say "  Attivita' all'avvio: presente" } else { Say "  Attivita' all'avvio: assente" }
    $zt = Invoke-Zt @('listnetworks')
    if ($zt) { Say "  ZeroTier:"; $zt | ForEach-Object { Say "    $_" } }
}

# ------------------------------------------------------------------ modalita'
if ($Status) { Show-Status; exit 0 }

if ($Apply) {
    # Avvio: attende la scheda ZeroTier e riapplica l'inoltro.
    $cfg = if (Test-Path $ConfigFile) { Get-Content $ConfigFile -Raw | ConvertFrom-Json } else { $null }
    for ($t = 0; $t -lt 60; $t++) { if ((Get-ZtIfs).Count -gt 0) { break }; Start-Sleep 5 }
    $phy = Get-PhysicalIf
    Set-Forwarding (@($phy) + (Get-ZtIfs)) 'Enabled'
    if ($cfg -and $cfg.Nat -and -not (Get-NetNat -Name $NatName -ErrorAction SilentlyContinue)) {
        try { New-NetNat -Name $NatName -InternalIPInterfaceAddressPrefix $cfg.ZtPrefix | Out-Null } catch {}
    }
    exit 0
}

if ($Remove) {
    Say "`n== Rimozione gateway ZeroTier ==" Cyan
    Get-NetNat -Name $NatName -ErrorAction SilentlyContinue | Remove-NetNat -Confirm:$false
    Ok 'WinNAT rimosso (se presente)'
    # Annulla solo quello che lo script ha cambiato (Hyper-V, ICS, altre VPN restano intatti).
    $cfg = if (Test-Path $ConfigFile) { Get-Content $ConfigFile -Raw | ConvertFrom-Json } else { $null }
    if ($cfg -and $cfg.PSObject.Properties['Ifaces']) {
        $mine = @($cfg.Ifaces | ForEach-Object { Get-NetIPInterface -AddressFamily IPv4 -InterfaceAlias $_ -ErrorAction SilentlyContinue })
        $prevRouter = [int]$cfg.PrevRouter
    } else {
        Warn 'Configurazione originale non trovata: disattivo l''inoltro solo su scheda LAN e schede ZeroTier.'
        $mine = @(Get-PhysicalIf) + (Get-ZtIfs)
        $prevRouter = 0
    }
    Set-Forwarding ($mine | Where-Object { $_.Forwarding -eq 'Enabled' }) 'Disabled'
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -Name IPEnableRouter -Value $prevRouter
    Ok "IPEnableRouter = $prevRouter (valore precedente)"
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Ok "Attivita' all'avvio rimossa"
    Remove-Item $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
    Warn 'Se avevi usato RRAS: Uninstall-RemoteAccess (o disabilita "Routing e accesso remoto").'
    Warn 'Ricordati di togliere la Managed Route in ZeroTier Central / ztncui.'
    exit 0
}

# ------------------------------------------------------------------ installazione
Say "`n== Configurazione gateway ZeroTier -> LAN ==" Cyan

# 1. ZeroTier
if (-not (Get-ZtCli)) {
    Warn 'ZeroTier non e'' installato.'
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        Say '  Installo ZeroTier con winget...'
        winget install --id ZeroTier.ZeroTierOne -e --accept-source-agreements --accept-package-agreements
        Start-Sleep 10
    } else {
        Fail 'Installa ZeroTier da https://www.zerotier.com/download/ e rilancia lo script.'
        exit 1
    }
}
if (-not $NetworkId -and (Get-ZtIfs).Count -eq 0) {
    $NetworkId = Read-Host '  ID rete ZeroTier a cui unirsi (16 caratteri, Invio per saltare)'
}
if ($NetworkId) {
    if ($NetworkId -notmatch '^[0-9a-fA-F]{16}$') { Fail "ID rete non valido: $NetworkId"; exit 1 }
    Invoke-Zt @('join', $NetworkId) | Out-Null
    Ok "Join alla rete $NetworkId richiesto: autorizza il membro in ZeroTier Central / ztncui."
    Say '  Attendo la scheda ZeroTier (max 2 minuti)...'
    for ($t = 0; $t -lt 24; $t++) { if ((Get-ZtIfs).Count -gt 0 -and (Get-Prefix (Get-ZtIfs)[0].InterfaceIndex)) { break }; Start-Sleep 5 }
}

$phy = Get-PhysicalIf
$zts = Get-ZtIfs
if ($zts.Count -eq 0) { Fail 'Nessuna scheda ZeroTier connessa (membro non ancora autorizzato?). Rilancia dopo.'; exit 1 }
if ($zts.Count -gt 1 -and -not $ZeroTierInterface) {
    Warn "Piu' reti ZeroTier attive: uso tutte per l'inoltro; il NAT sulla prima. Usa -ZeroTierInterface per sceglierne una."
}
$zt = $zts[0]
$ztp = Get-Prefix $zt.InterfaceIndex
$lanp = Get-Prefix $phy.InterfaceIndex
Ok "Scheda LAN:      $($phy.InterfaceAlias)  ($($lanp.IP), rete $($lanp.Prefix))"
Ok "Scheda ZeroTier: $($zt.InterfaceAlias)  ($($ztp.IP), rete $($ztp.Prefix))"

# 2. Inoltro IP (= net.ipv4.ip_forward=1)
# Ricorda lo stato precedente, cosi' -Remove annulla solo le modifiche dello script.
$oldCfg = if (Test-Path $ConfigFile) { Get-Content $ConfigFile -Raw | ConvertFrom-Json } else { $null }
$changed = @(@($phy) + $zts | Where-Object { $_.Forwarding -ne 'Enabled' } | ForEach-Object { $_.InterfaceAlias })
if ($oldCfg -and $oldCfg.PSObject.Properties['Ifaces']) { $changed = @(@($oldCfg.Ifaces) + $changed | Select-Object -Unique) }
$prevRouter = if ($oldCfg -and $oldCfg.PSObject.Properties['PrevRouter']) { [int]$oldCfg.PrevRouter }
              else { [int](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters').IPEnableRouter }
Set-Forwarding (@($phy) + $zts) 'Enabled'
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -Name IPEnableRouter -Value 1
Ok 'IPEnableRouter = 1 (persistente)'

# 3. NAT (= iptables -t nat -A POSTROUTING -o PHY -j MASQUERADE)
$natMode = 'nessuno'
if (-not $NoNat) {
    Get-NetNat -Name $NatName -ErrorAction SilentlyContinue | Remove-NetNat -Confirm:$false
    try {
        New-NetNat -Name $NatName -InternalIPInterfaceAddressPrefix $ztp.Prefix | Out-Null
        $natMode = 'WinNAT'
        Ok "NAT WinNAT: $($ztp.Prefix) -> esce mascherato da $($lanp.IP)"
    } catch {
        Warn "WinNAT non disponibile: $($_.Exception.Message)"
        $isServer = (Get-CimInstance Win32_OperatingSystem).ProductType -ne 1
        if ($isServer) {
            Say '  Windows Server: configuro RRAS NAT...'
            Install-WindowsFeature Routing -IncludeManagementTools | Out-Null
            try { Install-RemoteAccess -VpnType RoutingOnly -ErrorAction Stop } catch { Warn "RRAS: $($_.Exception.Message)" }
            netsh routing ip nat install | Out-Null
            netsh routing ip nat add interface "$($phy.InterfaceAlias)" full | Out-Null
            netsh routing ip nat add interface "$($zt.InterfaceAlias)" private | Out-Null
            Restart-Service RemoteAccess -ErrorAction SilentlyContinue
            $natMode = 'RRAS'
            Ok "NAT RRAS: '$($zt.InterfaceAlias)' privata -> '$($phy.InterfaceAlias)' pubblica"
        } else {
            Fail 'NAT non configurato. Alternative:'
            Say  "       a) sul router/firewall LAN aggiungi la rotta $($ztp.Prefix) via $($lanp.IP) (senza NAT, piu' pulito)"
            Say  "       b) abilita Hyper-V/Contenitori (fornisce WinNAT) e rilancia"
        }
    }
} else {
    Warn "Senza NAT: sul router LAN serve la rotta $($ztp.Prefix) via $($lanp.IP)."
}

# 4. Persistenza (= iptables-persistent)
New-Item -ItemType Directory -Force $InstallDir | Out-Null
if ($PSCommandPath) { Copy-Item $PSCommandPath (Join-Path $InstallDir 'zt-gateway.ps1') -Force }
else { Warn "Script lanciato senza file: l'attivita' all'avvio non puo' essere creata (scarica il .ps1 e rilancialo)." }
[pscustomobject]@{ Nat = ($natMode -eq 'WinNAT'); ZtPrefix = $ztp.Prefix; Ifaces = $changed; PrevRouter = $prevRouter } |
    ConvertTo-Json | Set-Content $ConfigFile -Encoding UTF8
if (Test-Path (Join-Path $InstallDir 'zt-gateway.ps1')) {
    $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$InstallDir\zt-gateway.ps1`" -Apply"
    $trg = New-ScheduledTaskTrigger -AtStartup
    $pr  = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest
    Register-ScheduledTask -TaskName $TaskName -Action $act -Trigger $trg -Principal $pr -Force | Out-Null
    Ok "Attivita' all'avvio registrata ('$TaskName')"
}

# 5. Promemoria
Say "`n== Fatto ==" Cyan
Say "  In ZeroTier Central / ztncui aggiungi la Managed Route:" White
Say "      $($lanp.Prefix)   via   $($ztp.IP)" White
Say "  Verifica da un altro membro ZeroTier:  ping <un IP della LAN $($lanp.Prefix)>"
Say "  Stato:     .\zt-gateway.ps1 -Status"
Say "  Rimozione: .\zt-gateway.ps1 -Remove"
