$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
$unformatted = gofmt -l .
if ($unformatted) { Write-Host "gofmt needed:`n$unformatted"; exit 1 }
go vet ./...
exit $LASTEXITCODE
