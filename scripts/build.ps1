$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
$version = (git describe --tags --always --dirty 2>$null)
if (-not $version) { $version = '0.1.0-dev' }
New-Item -ItemType Directory -Force bin | Out-Null
go build -trimpath -ldflags "-X main.Version=$version" -o bin/ ./cmd/...
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "built $version -> bin/"
