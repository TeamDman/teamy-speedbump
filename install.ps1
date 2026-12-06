param(
    [switch]$UpgradeService
)

$ErrorActionPreference = 'Stop'
$serviceName = 'TeamySpeedbump'
$hardenedExe = Join-Path $env:ProgramFiles 'TeamySpeedbump\teamy-speedbump.exe'

# Query SCM directly via `sc.exe` (avoiding WMI/Get-CimInstance in case WMI svchost is suspended).
$scConfig = & sc.exe qc $serviceName 2>$null
$serviceExists = ($LASTEXITCODE -eq 0)
if ($serviceExists) {
    $binLine = ($scConfig | Select-String -Pattern 'BINARY_PATH_NAME' | Select-Object -First 1).ToString()
    if ($binLine -and $binLine -notlike "*$hardenedExe*") {
        Write-Host "Stopping legacy $serviceName service before reinstalling CLI..."
        if (Get-Command teamy-speedbump -ErrorAction SilentlyContinue) {
            & teamy-speedbump service stop 2>$null | Out-Null
            Start-Sleep -Seconds 1
        }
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

if ($serviceExists) {
    Write-Host "CLI updated. Run 'teamy-speedbump service upgrade' or './install.ps1 -UpgradeService' to restage the hardened Program Files service binary."
}
