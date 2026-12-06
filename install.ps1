param(
    [switch]$UpgradeService
)

$ErrorActionPreference = 'Stop'
$serviceName = 'TeamySpeedbump'
$hardenedExe = Join-Path $env:ProgramFiles 'TeamySpeedbump\teamy-speedbump.exe'

# If an older service instance is still running out of CARGO_HOME\bin, stop it before `cargo install`.
$service = Get-CimInstance Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue
if ($service -and $service.State -eq 'Running' -and $service.PathName -notlike "*$hardenedExe*") {
    Write-Host "Stopping legacy $serviceName service before reinstalling CLI..."
    if (Get-Command teamy-speedbump -ErrorAction SilentlyContinue) {
        & teamy-speedbump service stop
        Start-Sleep -Seconds 1
    }
}

cargo install --path . --force --locked
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

if ($UpgradeService) {
    & teamy-speedbump service upgrade
    exit $LASTEXITCODE
}

if ($service) {
    Write-Host "CLI updated. Run 'teamy-speedbump service upgrade' or './install.ps1 -UpgradeService' to restage the hardened Program Files service binary."
}
