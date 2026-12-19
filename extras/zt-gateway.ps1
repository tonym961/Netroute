<#
.SYNOPSIS
  Trasforma un PC Windows in gateway ZeroTier -> LAN (equivalente Windows di:
  ip_forward=1 + iptables MASQUERADE + FORWARD + iptables-persistent).

.DESCRIPTION
  - (opz.) installa ZeroTier con winget e fa il join alla rete
  - se il PC e' gia' in una o piu' reti ZeroTier, le elenca: Invio = gateway per TUTTE,
    oppure scegli i numeri (es. 1,3) o 0 per unirti a un'altra rete
  - abilita l'inoltro IP sulla scheda fisica e sulle schede ZeroTier scelte (+ IPEnableRouter)
  - configura il NAT (MASQUERADE) dei client ZeroTier verso la LAN:
      * Windows 10/11: WinNAT (New-NetNat), uno per rete (alcune versioni ne accettano uno solo)
      * Windows Server senza WinNAT: RRAS NAT
  - registra un'attivita' all'avvio che riapplica l'inoltro (sopravvive a riavvii
    e al ricrearsi delle schede ZeroTier)
  - -Remove annulla solo cio' che lo script ha cambiato

  Uso (si auto-eleva con UAC):
    powershell -ExecutionPolicy Bypass -File .\zt-gateway.ps1                 # menu interattivo
    powershell -ExecutionPolicy Bypass -File .\zt-gateway.ps1 -All            # tutte le reti, senza domande
    powershell -ExecutionPolicy Bypass -File .\zt-gateway.ps1 -NetworkId 1234567890abcdef
    powershell -ExecutionPolicy Bypass -File .\zt-gateway.ps1 -Status
    powershell -ExecutionPolicy Bypass -File .\zt-gateway.ps1 -Remove

  Dopo: in ZeroTier Central (o ztncui), per ogni rete, aggiungi la Managed Route
    <subnet LAN>  via  <IP ZeroTier di questo PC in quella rete>
  e autorizza il membro.

  Autore: Antonino Miccio
#>
[CmdletBinding()]
param(
    [string[]]$NetworkId,        # una o piu' reti ZeroTier (join se mancanti); salta il menu
    [switch]$All,                # gateway per tutte le reti gia' presenti, senza menu
    [string]$PhysicalInterface,  # alias della scheda LAN (default: quella con la rotta di default)
    [switch]$NoNat,              # solo inoltro, senza NAT (serve una rotta di ritorno sul router LAN)
    [switch]$Status,
    [switch]$Remove,
    [switch]$Apply               # uso interno: riapplica l'inoltro all'avvio (attivita' pianificata)
)

$ErrorActionPreference = 'Stop'
$NatPrefix  = 'ZTGateway'
$TaskName   = 'ZeroTier Gateway - inoltro IP'
$InstallDir = Join-Path $env:ProgramData 'ZTGateway'
$ConfigFile = Join-Path $InstallDir 'config.json'
$TcpipKey   = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'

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
            if ($v -is [switch]) { if ($v) { $a += "-$k" } }
            elseif ($v -is [array]) { $a += "-$k"; $a += ($v -join ',') }
            else { $a += "-$k"; $a += "`"$v`"" }
        }
        Start-Process powershell.exe -Verb RunAs -ArgumentList $a
        exit
    }
    Fail 'Serve una PowerShell avviata come amministratore.'
    exit 1
}

# ------------------------------------------------------------------ helper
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

# Confronto esatto: gli alias ZeroTier contengono [ ] che -InterfaceAlias tratterebbe come jolly.
function Get-IfByAlias([string]$alias) {
    Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias -eq $alias } | Select-Object -First 1
}

function Get-ZtIfById([string]$id) {
    Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.InterfaceAlias.ToLower().Contains("[$($id.ToLower())]") } | Select-Object -First 1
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

function Get-PhysicalIf {
    if ($PhysicalInterface) {
        $i = Get-IfByAlias $PhysicalInterface
        if (-not $i) { throw "Scheda '$PhysicalInterface' non trovata." }
        return $i
    }
    $def = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Where-Object { $_.InterfaceAlias -notlike 'ZeroTier*' } |
        Sort-Object { $_.RouteMetric + (Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4).InterfaceMetric } |
        Select-Object -First 1
    if (-not $def) { throw 'Nessuna rotta di default su una scheda fisica: specifica -PhysicalInterface.' }
    Get-NetIPInterface -AddressFamily IPv4 -InterfaceIndex $def.InterfaceIndex
}

# Reti ZeroTier presenti: da "zerotier-cli -j listnetworks", con ripiego sulle schede "ZeroTier One [<id>]".
function Get-ZtNetworks {
    $out = @()
    try {
        $raw = (Invoke-Zt @('-j', 'listnetworks') | Out-String).Trim()
        if ($raw.StartsWith('[')) {
            $parsed = ConvertFrom-Json $raw
            $out = @($parsed | ForEach-Object {
                [pscustomobject]@{
                    Id        = [string]$_.nwid
                    Name      = [string]$_.name
                    Status    = [string]$_.status
                    Addresses = @($_.assignedAddresses | Where-Object { $_ -notmatch ':' })
                }
            })
        }
    } catch {}
    if ($out.Count -gt 0) { return $out }
    @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.InterfaceAlias -match '^ZeroTier.*\[([0-9a-fA-F]{16})\]') {
            $p = Get-Prefix $_.InterfaceIndex
            [pscustomobject]@{ Id = $Matches[1].ToLower(); Name = ''; Status = [string]$_.ConnectionState
                               Addresses = @($(if ($p) { "$($p.IP)" })) }
        }
    })
}

function Set-Forwarding($ifs, [string]$state) {
    foreach ($i in @($ifs)) {
        if (-not $i) { continue }
        Set-NetIPInterface -InterfaceIndex $i.InterfaceIndex -AddressFamily IPv4 -Forwarding $state
        Ok "Inoltro $state su '$($i.InterfaceAlias)'"
    }
}

function Read-Config {
    if (Test-Path $ConfigFile) { try { return Get-Content $ConfigFile -Raw | ConvertFrom-Json } catch {} }
    return $null
}
function Get-CfgList($cfg, [string]$name) {
    if ($cfg -and $cfg.PSObject.Properties[$name]) { return @($cfg.$name | Where-Object { $_ }) }
    return @()
}

function Show-Status {
    Say "`n== Stato gateway ZeroTier ==" Cyan
    $r = (Get-ItemProperty $TcpipKey).IPEnableRouter
    Say ("  IPEnableRouter (registro): " + $(if ($r -eq 1) { 'attivo' } else { 'non attivo' }))
    Get-NetIPInterface -AddressFamily IPv4 | Where-Object { $_.Forwarding -eq 'Enabled' } |
        ForEach-Object { Say "  Inoltro attivo su: $($_.InterfaceAlias)" }
    $nat = @(Get-NetNat -ErrorAction SilentlyContinue)
    if ($nat.Count) { $nat | ForEach-Object { Say "  WinNAT '$($_.Name)': $($_.InternalIPInterfaceAddressPrefix)" } } else { Say '  WinNAT: nessuno' }
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) { Say "  Attivita' all'avvio: presente" } else { Say "  Attivita' all'avvio: assente" }
    $cfg = Read-Config
    if ($cfg) { Say "  Reti servite: $((Get-CfgList $cfg 'ZtAliases') -join ', ')" }
    $zt = Invoke-Zt @('listnetworks')
    if ($zt) { Say "  ZeroTier:"; $zt | ForEach-Object { Say "    $_" } }
}

# ------------------------------------------------------------------ modalita'
if ($Status) { Show-Status; exit 0 }

if ($Apply) {
    # Avvio: attende le schede ZeroTier scelte e riapplica inoltro e NAT.
    $cfg = Read-Config
    $aliases = Get-CfgList $cfg 'ZtAliases'
    for ($t = 0; $t -lt 60; $t++) {
        if (@($aliases | Where-Object { Get-IfByAlias $_ }).Count -eq $aliases.Count) { break }
        Start-Sleep 5
    }
    Set-Forwarding (@(Get-PhysicalIf) + @($aliases | ForEach-Object { Get-IfByAlias $_ })) 'Enabled'
    foreach ($n in (Get-CfgList $cfg 'Nats')) {
        if (-not (Get-NetNat -Name $n.Name -ErrorAction SilentlyContinue)) {
            try { New-NetNat -Name $n.Name -InternalIPInterfaceAddressPrefix $n.Prefix | Out-Null } catch {}
        }
    }
    exit 0
}

if ($Remove) {
    Say "`n== Rimozione gateway ZeroTier ==" Cyan
    Get-NetNat -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "$NatPrefix*" } | Remove-NetNat -Confirm:$false
    Ok 'WinNAT dello script rimossi (se presenti)'
    # Annulla solo quello che lo script ha cambiato (Hyper-V, ICS, altre VPN restano intatti).
    $cfg = Read-Config
    if ($cfg -and $cfg.PSObject.Properties['Ifaces']) {
        $mine = @(Get-CfgList $cfg 'Ifaces' | ForEach-Object { Get-IfByAlias $_ })
        $prevRouter = [int]$cfg.PrevRouter
    } else {
        Warn 'Configurazione originale non trovata: disattivo l''inoltro solo su scheda LAN e schede ZeroTier.'
        $mine = @(Get-PhysicalIf) + @(Get-NetIPInterface -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -like 'ZeroTier*' })
        $prevRouter = 0
    }
    Set-Forwarding ($mine | Where-Object { $_ -and $_.Forwarding -eq 'Enabled' }) 'Disabled'
    Set-ItemProperty $TcpipKey -Name IPEnableRouter -Value $prevRouter
    Ok "IPEnableRouter = $prevRouter (valore precedente)"
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Ok "Attivita' all'avvio rimossa"
    Remove-Item $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
    Warn 'Se avevi usato RRAS: Uninstall-RemoteAccess (o disabilita "Routing e accesso remoto").'
    Warn 'Ricordati di togliere le Managed Route in ZeroTier Central / ztncui.'
    exit 0
}

# ------------------------------------------------------------------ installazione
Say "`n== Configurazione gateway ZeroTier -> LAN ==" Cyan

# 1. ZeroTier installato?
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

function Join-ZtNetwork([string]$id) {
    $id = $id.Trim().ToLower()
    if ($id -notmatch '^[0-9a-f]{16}$') { Fail "ID rete non valido: '$id'"; exit 1 }
    Invoke-Zt @('join', $id) | Out-Null
    Ok "Join alla rete $id richiesto: autorizza il membro in ZeroTier Central / ztncui."
    return $id
}

# 2. Scelta delle reti
$nets = @(Get-ZtNetworks)
$selIds = @()
if ($NetworkId) {
    foreach ($id in @($NetworkId | ForEach-Object { $_ -split '[,; ]' } | Where-Object { $_ })) {
        $id = $id.Trim().ToLower()
        if ($nets | Where-Object { $_.Id -eq $id }) { Ok "Rete $id gia' presente." } else { $id = Join-ZtNetwork $id }
        $selIds += $id
    }
} elseif ($nets.Count -eq 0) {
    $in = Read-Host '  Questo PC non e'' in nessuna rete ZeroTier. ID rete a cui unirsi (16 caratteri)'
    if (-not $in) { Fail 'Nessuna rete indicata.'; exit 1 }
    $selIds = @(Join-ZtNetwork $in)
} elseif ($All -or $nets.Count -eq 1) {
    $selIds = @($nets | ForEach-Object { $_.Id })
    Ok "Reti ZeroTier: $($selIds -join ', ')"
} else {
    Say "`n  Reti ZeroTier gia' presenti su questo PC:" White
    for ($k = 0; $k -lt $nets.Count; $k++) {
        $n = $nets[$k]
        Say ("    {0}) {1}  {2,-22} {3,-14} {4}" -f ($k + 1), $n.Id, $n.Name, $n.Status, ($n.Addresses -join ', ')) White
    }
    Say  "    0) unisciti a un'altra rete" White
    while ($true) {
        $c = (Read-Host '  Per quali reti fare da gateway? [Invio = TUTTE, oppure es. 1,3]').Trim()
        if (-not $c) { $selIds = @($nets | ForEach-Object { $_.Id }); break }
        if ($c -eq '0') { $selIds = @(Join-ZtNetwork (Read-Host '  ID rete a cui unirsi (16 caratteri)')); break }
        $nums = @($c -split '[,; ]' | Where-Object { $_ })
        if (@($nums | Where-Object { $_ -notmatch '^\d+$' -or [int]$_ -lt 1 -or [int]$_ -gt $nets.Count }).Count -eq 0) {
            $selIds = @($nums | ForEach-Object { $nets[[int]$_ - 1].Id } | Select-Object -Unique); break
        }
        Warn 'Scelta non valida.'
    }
}

# 3. Attende che le schede delle reti scelte siano pronte (membro autorizzato, IP assegnato).
$zts = @()
foreach ($id in $selIds) {
    $i = $null
    for ($t = 0; $t -lt 24; $t++) {
        $i = Get-ZtIfById $id
        if ($i -and $i.ConnectionState -eq 'Connected' -and (Get-Prefix $i.InterfaceIndex)) { break }
        if ($t -eq 0) { Say "  Attendo la scheda della rete $id (max 2 minuti)..." }
        $i = $null; Start-Sleep 5
    }
    if ($i) { $zts += $i } else { Warn "Rete $id non pronta (membro non autorizzato o senza IP): la salto. Rilancia lo script dopo." }
}
if ($zts.Count -eq 0) { Fail 'Nessuna scheda ZeroTier pronta.'; exit 1 }

$phy  = Get-PhysicalIf
$lanp = Get-Prefix $phy.InterfaceIndex
Ok "Scheda LAN: $($phy.InterfaceAlias)  ($($lanp.IP), rete $($lanp.Prefix))"
foreach ($z in $zts) { $p = Get-Prefix $z.InterfaceIndex; Ok "ZeroTier:   $($z.InterfaceAlias)  ($($p.IP), rete $($p.Prefix))" }

# 4. Inoltro IP (= net.ipv4.ip_forward=1), ricordando lo stato precedente per -Remove.
$oldCfg  = Read-Config
$changed = @(@($phy) + $zts | Where-Object { $_.Forwarding -ne 'Enabled' } | ForEach-Object { $_.InterfaceAlias })
$changed = @(@(Get-CfgList $oldCfg 'Ifaces') + $changed | Select-Object -Unique)
$prevRouter = if ($oldCfg -and $oldCfg.PSObject.Properties['PrevRouter']) { [int]$oldCfg.PrevRouter }
              else { [int](Get-ItemProperty $TcpipKey).IPEnableRouter }
Set-Forwarding (@($phy) + $zts) 'Enabled'
Set-ItemProperty $TcpipKey -Name IPEnableRouter -Value 1
Ok 'IPEnableRouter = 1 (persistente)'

# 5. NAT (= iptables -t nat -A POSTROUTING -o PHY -j MASQUERADE), uno per rete.
$nats = @(); $noNat = @(); $rras = $false
if (-not $NoNat) {
    Get-NetNat -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "$NatPrefix*" } | Remove-NetNat -Confirm:$false
    foreach ($z in $zts) {
        $p = Get-Prefix $z.InterfaceIndex
        $id = if ($z.InterfaceAlias -match '\[([0-9a-fA-F]{16})\]') { $Matches[1].ToLower() } else { "$($z.InterfaceIndex)" }
        $name = "$NatPrefix-$id"
        try {
            New-NetNat -Name $name -InternalIPInterfaceAddressPrefix $p.Prefix | Out-Null
            $nats += [pscustomobject]@{ Name = $name; Prefix = $p.Prefix }
            Ok "NAT WinNAT: $($p.Prefix) -> esce mascherato da $($lanp.IP)"
        } catch {
            Warn "WinNAT per $($p.Prefix) non riuscito: $($_.Exception.Message)"
            $noNat += $z
        }
    }
    $isServer = (Get-CimInstance Win32_OperatingSystem).ProductType -ne 1
    if ($noNat.Count -and $isServer) {
        Say '  Windows Server: configuro RRAS NAT per le reti rimaste...'
        Install-WindowsFeature Routing -IncludeManagementTools | Out-Null
        try { Install-RemoteAccess -VpnType RoutingOnly -ErrorAction Stop } catch { Warn "RRAS: $($_.Exception.Message)" }
        netsh routing ip nat install | Out-Null
        netsh routing ip nat add interface "$($phy.InterfaceAlias)" full | Out-Null
        foreach ($z in $noNat) { netsh routing ip nat add interface "$($z.InterfaceAlias)" private | Out-Null; Ok "NAT RRAS: '$($z.InterfaceAlias)' privata" }
        Restart-Service RemoteAccess -ErrorAction SilentlyContinue
        $rras = $true; $noNat = @()
    }
    foreach ($z in $noNat) {
        $p = Get-Prefix $z.InterfaceIndex
        Fail "Senza NAT per $($p.Prefix) (questo Windows accetta un solo WinNAT). Alternativa piu' pulita:"
        Say  "       sul router/firewall LAN aggiungi la rotta $($p.Prefix) via $($lanp.IP)"
    }
} else {
    foreach ($z in $zts) { $p = Get-Prefix $z.InterfaceIndex; Warn "Senza NAT: sul router LAN serve la rotta $($p.Prefix) via $($lanp.IP)." }
}

# 6. Persistenza (= iptables-persistent)
New-Item -ItemType Directory -Force $InstallDir | Out-Null
if ($PSCommandPath) { Copy-Item $PSCommandPath (Join-Path $InstallDir 'zt-gateway.ps1') -Force }
else { Warn "Script lanciato senza file: l'attivita' all'avvio non puo' essere creata (scarica il .ps1 e rilancialo)." }
[pscustomobject]@{
    ZtAliases  = @($zts | ForEach-Object { $_.InterfaceAlias })
    Nats       = $nats
    Rras       = $rras
    Ifaces     = $changed
    PrevRouter = $prevRouter
} | ConvertTo-Json -Depth 4 | Set-Content $ConfigFile -Encoding UTF8
if (Test-Path (Join-Path $InstallDir 'zt-gateway.ps1')) {
    $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$InstallDir\zt-gateway.ps1`" -Apply"
    $trg = New-ScheduledTaskTrigger -AtStartup
    $pr  = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest
    Register-ScheduledTask -TaskName $TaskName -Action $act -Trigger $trg -Principal $pr -Force | Out-Null
    Ok "Attivita' all'avvio registrata ('$TaskName')"
}

# 7. Promemoria
Say "`n== Fatto ==" Cyan
Say "  In ZeroTier Central / ztncui aggiungi, in OGNI rete, la Managed Route:" White
foreach ($z in $zts) {
    $p = Get-Prefix $z.InterfaceIndex
    $id = if ($z.InterfaceAlias -match '\[([0-9a-fA-F]{16})\]') { $Matches[1].ToLower() } else { $z.InterfaceAlias }
    Say "      rete $id :  $($lanp.Prefix)   via   $($p.IP)" White
}
Say "  Verifica da un altro membro ZeroTier:  ping <un IP della LAN $($lanp.Prefix)>"
Say "  Stato:     powershell -ExecutionPolicy Bypass -File $InstallDir\zt-gateway.ps1 -Status"
Say "  Rimozione: powershell -ExecutionPolicy Bypass -File $InstallDir\zt-gateway.ps1 -Remove"
