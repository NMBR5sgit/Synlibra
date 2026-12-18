# Full regression: lint, all tests (including binary smoke) and a record of
# results in test-results/ for docs/STATUS.md.
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
& ./scripts/lint.ps1
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
New-Item -ItemType Directory -Force test-results | Out-Null
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$out = "test-results/regression-$stamp.txt"
go test -count=1 -v ./... 2>&1 | Tee-Object -FilePath $out | Select-String -Pattern '^(ok|FAIL|---\s+FAIL|panic)' | ForEach-Object Line
$code = $LASTEXITCODE
$pass = (Select-String -Path $out -Pattern '^\s*--- PASS').Count
$fail = (Select-String -Path $out -Pattern '^\s*--- FAIL').Count
Write-Host "tests passed: $pass failed: $fail (log: $out)"
exit $code
