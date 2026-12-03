<#
.SYNOPSIS
  DATA-03 - Generateur d'activite normale (benign) pour la VM Windows.

.DESCRIPTION
  Pendant -DurationMinutes (30 par defaut), enchaine au hasard des actions normales :
    - connexions reseau (DNS, TCP 445, acces au partage administratif local)
    - commandes PowerShell d'administration (Get-Service, Get-Process, ipconfig...)
    - creation / copie / renommage / suppression de fichiers dans un dossier temporaire
  A la fin (ou si on l'arrete avec Ctrl+C), ecrit UNE ligne au format du contrat C2
  (schemas/C2_ground_truth_v1.schema.json) dans le fichier de verite terrain :
    run_id,campaign,scenario_id,mitre_id,host,start_utc,end_utc,kind,operator,notes
  avec kind=benign et mitre_id vide. Toutes les heures sont en UTC.
  Le run_id des sessions normales commence a R-900 (R-900, R-901...), pour ne pas
  entrer en conflit avec les runs d'attaque (R-100 et suivants).

  Aucune action n'est malveillante : pas de commande encodee, pas de telechargement,
  pas de modification du systeme. Le dossier temporaire est supprime a la fin.

.PARAMETER Campaign
  Numero de campagne (1, 2, 3 pour l'apprentissage ; 99 pour la campagne de validation V).

.PARAMETER HostName
  DOIT etre egal a agent.name dans Wazuh (ex. SOC-ENDPOINT), pas au nom Windows.

.EXAMPLE
  # Vraie session de 30 min sur la VM Windows
  powershell -ExecutionPolicy Bypass -File .\benign_activity.ps1 -Campaign 1 -OutCsv C:\lab\ground_truth.csv

.EXAMPLE
  # Test rapide de 2 min sur un fichier de test
  powershell -ExecutionPolicy Bypass -File .\lab\benign_activity.ps1 -Campaign 1 -DurationMinutes 2 -OutCsv $env:TEMP\test_gt.csv
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidateRange(1, 999)][int]$Campaign,
    [ValidateRange(1, 240)][int]$DurationMinutes = 30,
    [string]$OutCsv = ".\ground_truth.csv",
    [ValidatePattern('^B[0-9]{2,}$')][string]$ScenarioId = "B01",
    [string]$HostName = "SOC-ENDPOINT",
    [string]$Operator = "script",
    [string]$TargetHost = "localhost",
    [ValidateRange(1, 300)][int]$MinPauseSec = 5,
    [ValidateRange(1, 300)][int]$MaxPauseSec = 20
)

$ErrorActionPreference = "Continue"
$Header  = "run_id,campaign,scenario_id,mitre_id,host,start_utc,end_utc,kind,operator,notes"
$WorkDir = Join-Path $env:TEMP "benign_work"
$OutFull = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutCsv)
if ($MaxPauseSec -lt $MinPauseSec) { $MaxPauseSec = $MinPauseSec }

function Get-UtcNow {
    (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
}

function Write-Log([string]$Message) {
    Write-Host ("[{0}] {1}" -f (Get-UtcNow), $Message)
}

# Prochain run_id libre pour l'activite normale : R-900, R-901...
# Convention d'equipe (Sara, 03/12) : les sessions benign sont numerotees a partir de R-900,
# pour ne jamais entrer en conflit avec les runs d'attaque (R-100, R-101... de Khadija).
# On ne regarde donc que les numeros >= 900 deja presents dans le CSV.
$BenignRunStart = 900
function Get-NextRunId([string]$Path) {
    $max = $BenignRunStart - 1
    if (Test-Path $Path) {
        foreach ($line in Get-Content $Path) {
            if ($line -match '^R-(\d+),') {
                $n = [int]$Matches[1]
                if ($n -ge $BenignRunStart -and $n -gt $max) { $max = $n }
            }
        }
    }
    return ("R-{0:D3}" -f ($max + 1))
}

# Ajoute une ligne au CSV (UTF-8 sans BOM, en-tete cree si le fichier n'existe pas).
function Add-CsvLine([string]$Path, [string]$Line) {
    $enc = New-Object System.Text.UTF8Encoding($false)
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force $dir | Out-Null }
    if (-not (Test-Path $Path) -or (Get-Item $Path).Length -eq 0) {
        [System.IO.File]::WriteAllText($Path, $Header + "`n", $enc)
    }
    $prefix = ""
    $existing = [System.IO.File]::ReadAllText($Path)
    if ($existing.Length -gt 0 -and -not $existing.EndsWith("`n")) { $prefix = "`n" }
    [System.IO.File]::AppendAllText($Path, $prefix + $Line + "`n", $enc)
}

# --- Actions normales -------------------------------------------------------

function Invoke-NetworkActivity {
    Resolve-DnsName $TargetHost -ErrorAction SilentlyContinue | Out-Null
    Test-NetConnection -ComputerName $TargetHost -Port 445 -InformationLevel Quiet `
        -WarningAction SilentlyContinue | Out-Null
    # Acces au partage administratif local : produit une connexion reseau (necessite les droits admin).
    Get-ChildItem "\\$TargetHost\C$" -ErrorAction SilentlyContinue | Select-Object -First 5 | Out-Null
    return "connexion reseau vers $TargetHost"
}

# Chaque commande est lancee dans un nouveau powershell.exe (ou un executable natif)
# pour que Sysmon (Event ID 1) enregistre une vraie ligne de commande d'administration.
$AdminCommands = @(
    @{ Exe = "powershell.exe"; Args = "-NoProfile -Command Get-Service | Where-Object Status -eq 'Running' | Measure-Object" },
    @{ Exe = "powershell.exe"; Args = "-NoProfile -Command Get-Process | Sort-Object CPU -Descending | Select-Object -First 5" },
    @{ Exe = "powershell.exe"; Args = "-NoProfile -Command Get-WinEvent -LogName System -MaxEvents 20" },
    @{ Exe = "powershell.exe"; Args = "-NoProfile -Command Get-LocalUser" },
    @{ Exe = "powershell.exe"; Args = "-NoProfile -Command Get-ScheduledTask | Select-Object -First 10" },
    @{ Exe = "powershell.exe"; Args = "-NoProfile -Command Get-HotFix | Select-Object -First 5" },
    @{ Exe = "powershell.exe"; Args = "-NoProfile -Command Get-PSDrive -PSProvider FileSystem" },
    @{ Exe = "ipconfig.exe";   Args = "/all" },
    @{ Exe = "hostname.exe";   Args = "" },
    @{ Exe = "whoami.exe";     Args = "" },
    @{ Exe = "netstat.exe";    Args = "-an" }
)

function Invoke-AdminActivity {
    $c = Get-Random -InputObject $AdminCommands
    $p = @{ FilePath = $c.Exe; WindowStyle = "Hidden"; Wait = $true }
    if ($c.Args) { $p.ArgumentList = $c.Args }
    Start-Process @p
    return ("admin : {0} {1}" -f $c.Exe, $c.Args).Trim()
}

function Invoke-FileActivity {
    New-Item -ItemType Directory -Force $WorkDir | Out-Null
    $name = "rapport_{0}.txt" -f (Get-Random -Maximum 99999)
    $src  = Join-Path $WorkDir $name
    Set-Content -Path $src -Value ("Rapport genere le {0}" -f (Get-UtcNow))
    $copy = Join-Path $WorkDir ("copie_" + $name)
    Copy-Item $src $copy
    Rename-Item $copy ("archive_" + $name)
    # Garde le dossier petit : on ne conserve que les 10 fichiers les plus recents.
    Get-ChildItem $WorkDir | Sort-Object LastWriteTime | Select-Object -SkipLast 10 | Remove-Item -Force
    return "fichiers : creation, copie, renommage de $name"
}

# --- Session ----------------------------------------------------------------

$start     = Get-UtcNow
$deadline  = (Get-Date).AddMinutes($DurationMinutes)
$count     = 0
$completed = $false

Write-Log "Debut de la session benign ($DurationMinutes min, campagne $Campaign, host $HostName)"
Write-Log "Verite terrain : $OutFull"

try {
    while ((Get-Date) -lt $deadline) {
        $kind = Get-Random -InputObject @("network", "admin", "admin", "file", "file")
        try {
            switch ($kind) {
                "network" { $msg = Invoke-NetworkActivity }
                "admin"   { $msg = Invoke-AdminActivity }
                "file"    { $msg = Invoke-FileActivity }
            }
            $count++
            Write-Log $msg
        } catch {
            Write-Log "Echec de l'action $kind : $($_.Exception.Message)"
        }
        $remaining = ($deadline - (Get-Date)).TotalSeconds
        if ($remaining -le 0) { break }
        $pause = Get-Random -Minimum $MinPauseSec -Maximum ($MaxPauseSec + 1)
        Start-Sleep -Seconds ([int][math]::Min($pause, [math]::Ceiling($remaining)))
    }
    $completed = $true
} finally {
    $end = Get-UtcNow
    if ($end -le $start) { Start-Sleep -Seconds 1; $end = Get-UtcNow }
    Remove-Item $WorkDir -Recurse -Force -ErrorAction SilentlyContinue

    $status = if ($completed) { "complete" } else { "interrompue" }
    $notes  = "Generateur activite normale DATA-03 - $count actions - session $status"
    $notes  = $notes -replace '[,"\r\n]', ' '

    $runId = Get-NextRunId $OutFull
    $row   = "$runId,$Campaign,$ScenarioId,,$HostName,$start,$end,benign,$Operator,$notes"
    Add-CsvLine -Path $OutFull -Line $row
    Write-Log "Fin de la session. Ligne ecrite :"
    Write-Host $row
}
