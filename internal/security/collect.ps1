# Gathers facts for the security check and prints them as JSON. Read-only.
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false

function Get-Unix($d) { if ($d) { [int64]([DateTimeOffset]$d).ToUnixTimeSeconds() } else { 0 } }

# Files whose signature is needed. They are checked together at the end.
$toCheck = @{}
function Add-Check($path) { if ($path) { $toCheck[$path.ToLower()] = $path } }

# The program file at the start of a command line.
function Get-Program($command) {
    $c = [Environment]::ExpandEnvironmentVariables("$command").Trim()
    if ($c -match '^"([^"]+)"') { $p = $Matches[1] }
    elseif ($c -match '^(.+?\.(exe|com|bat|cmd|vbs|js|ps1|scr))(\s|$)') { $p = $Matches[1] }
    else { $p = ($c -split '\s+')[0] }
    if ($p -and $p -notmatch '^[a-zA-Z]:\\') { $p = (Get-Command $p -CommandType Application | Select-Object -First 1).Source }
    "$p"
}

$startup = @()
# Windows' own tasks are skipped unless they run a script tool or a file kept
# outside the Windows folder, because malware can hide among them.
foreach ($t in Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -or "$($_.Actions.Execute)" -match 'powershell|pwsh|wscript|cscript|mshta|cmd(\.exe)?"?$|\\Users\\|AppData|ProgramData|\\Temp\\' }) {
    foreach ($a in $t.Actions | Where-Object { $_.Execute }) {
        $p = Get-Program ('"' + $a.Execute.Trim('"') + '"')
        Add-Check $p
        $startup += @{ kind = 'task'; name = $t.TaskName; command = "$($a.Execute) $($a.Arguments)".Trim(); path = $p
            hidden = [bool]$t.Settings.Hidden; admin = "$($t.Principal.RunLevel)" -eq 'Highest'; enabled = "$($t.State)" -ne 'Disabled' }
    }
}
foreach ($k in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run') {
    $key = Get-Item $k
    foreach ($n in $key.Property) {
        $v = "$($key.GetValue($n))"; $p = Get-Program $v; Add-Check $p
        $startup += @{ kind = 'registry'; name = $n; command = $v; path = $p; hidden = $false; admin = $false; enabled = $true }
    }
}
$wsh = New-Object -ComObject WScript.Shell
foreach ($f in Get-ChildItem -Force "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup" -File | Where-Object Name -ne 'desktop.ini') {
    $p = $f.FullName; $c = $p
    if ($f.Extension -eq '.lnk') { $l = $wsh.CreateShortcut($p); $p = $l.TargetPath; $c = "$p $($l.Arguments)".Trim() }
    Add-Check $p
    $startup += @{ kind = 'folder'; name = $f.Name; command = $c; path = $p; hidden = $false; admin = $false; enabled = $true }
}
foreach ($v in Get-CimInstance Win32_Service | Where-Object { $_.PathName -match '\\Users\\|\\ProgramData\\|\\Temp\\' }) {
    $p = Get-Program $v.PathName; Add-Check $p
    $startup += @{ kind = 'service'; name = $v.Name; command = $v.PathName; path = $p; hidden = $false; admin = $true; enabled = $v.StartMode -ne 'Disabled' }
}

$remote = @{}
foreach ($c in Get-NetTCPConnection -State Established | Where-Object { $_.RemoteAddress -notmatch '^(127\.|::|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|fe80|f[cd])' }) {
    $id = [int]$c.OwningProcess
    if (-not $remote.ContainsKey($id)) { $remote[$id] = @() }
    $remote[$id] += "$($c.RemoteAddress):$($c.RemotePort)"
}
$processes = @()
foreach ($p in Get-Process | Where-Object { $_.Id -gt 4 }) {
    $path = "$($p.Path)"
    # Checking a signature is slow, so only files in places any program can write to.
    if ($path -match '\\Users\\|\\ProgramData\\|\\Temp\\' -or ($path -and $path -notmatch '^[a-zA-Z]:\\(Windows|Program Files|Program Files \(x86\))\\')) { Add-Check $path }
    $processes += @{ pid = $p.Id; name = $p.ProcessName; path = $path; cpu = [double]$p.CPU; started = Get-Unix $p.StartTime
        remotes = @($remote[[int]$p.Id] | Where-Object { $_ } | Select-Object -Unique) }
}

$pool = [RunspaceFactory]::CreateRunspacePool(1, 6); $pool.Open()
$jobs = foreach ($path in $toCheck.Values) {
    $ps = [PowerShell]::Create().AddScript({
        param($path)
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return @{ path = $path; sig = 'Missing'; signer = '' } }
        $s = Get-AuthenticodeSignature -LiteralPath $path
        @{ path = $path; sig = "$($s.Status)"; signer = "$($s.SignerCertificate.Subject)" }
    }).AddArgument($path)
    $ps.RunspacePool = $pool
    @{ ps = $ps; run = $ps.BeginInvoke() }
}
$signatures = @(foreach ($j in $jobs) { $j.ps.EndInvoke($j.run) | ForEach-Object { $_ }; $j.ps.Dispose() })

$m = Get-MpComputerStatus
$pref = Get-MpPreference
$paths = @($pref.ExclusionPath | Where-Object { $_ })
$known = $null -ne $pref -and -not ("$paths" -like 'N/A*')
$names = @{}; foreach ($t in Get-MpThreat) { $names["$($t.ThreatID)"] = $t.ThreatName }
$threats = @(Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending | Select-Object -First 20 | ForEach-Object {
    @{ name = "$($names["$($_.ThreatID)"])"; when = Get-Unix $_.InitialDetectionTime; files = @($_.Resources | ForEach-Object { "$_" }) } })

@{
    startup = @($startup); processes = @($processes); signatures = $signatures; threats = $threats
    defender = @{ known = $null -ne $m; realtime = [bool]$m.RealTimeProtectionEnabled; updated = Get-Unix $m.AntivirusSignatureLastUpdated }
    exclusions = @{ known = $known
        paths = @(if ($known) { $paths }); processes = @(if ($known) { $pref.ExclusionProcess | Where-Object { $_ } }); extensions = @(if ($known) { $pref.ExclusionExtension | Where-Object { $_ } }) }
} | ConvertTo-Json -Depth 5 -Compress
