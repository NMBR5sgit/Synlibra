param([switch]$Short)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
$goArgs = @('test', '-count=1')
if ($Short) { $goArgs += '-short' }
$goArgs += './...'
go @goArgs
exit $LASTEXITCODE
