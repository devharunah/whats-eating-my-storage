# Builds storage-viewer.exe. Needs Node.js and Go.
param([ValidatePattern('^[\w.\-]+$')][string]$Version = 'dev')
$ErrorActionPreference = 'Stop'
$env:GOTOOLCHAIN = 'local' # use the installed Go; do not download another one

function Assert-Success($what) { if ($LASTEXITCODE -ne 0) { throw "$what failed" } }

Push-Location "$PSScriptRoot\web"
try {
    if (-not (Test-Path node_modules)) { npm.cmd ci --no-audit --no-fund; Assert-Success 'Installing packages' }
    npm.cmd run build; Assert-Success 'Building the screens'
} finally { Pop-Location }

Push-Location $PSScriptRoot
try {
    go build -trimpath -ldflags "-s -w -H windowsgui -X main.version=$Version" -o storage-viewer.exe .
    Assert-Success 'Building the program'
} finally { Pop-Location }
Write-Output "Done: $PSScriptRoot\storage-viewer.exe"
