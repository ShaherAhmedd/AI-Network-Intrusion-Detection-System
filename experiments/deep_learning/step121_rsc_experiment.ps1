$ErrorActionPreference = "Stop"

$root = "D:\AI INTRUSION SYSTEM"
$out = Join-Path $root "experiments\deep_learning"
$python = Join-Path $root ".venv\Scripts\python.exe"
$capture = Join-Path $out "step119_live_payload_audit.py"
$sourceReport = Join-Path $out "step119_live_payload_audit.json"
$restoreFile = Join-Path $out "step121_restore_rsc.ps1"

Set-Location $root

if (-not (Test-Path $python)) {
    throw "Python environment not found."
}

if (-not (Test-Path $capture)) {
    throw "STEP 119 capture script not found."
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)

if (-not $principal.IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)) {
    throw "Administrator PowerShell required."
}

$original = Get-NetAdapterRsc -Name "Wi-Fi" -ErrorAction Stop

if (-not $original.IPv4Enabled) {
    throw "IPv4 RSC is already disabled. Aborting."
}

# Write a recovery script before making any changes.
$recovery = @(
    '$ErrorActionPreference = "Stop"'
    'Enable-NetAdapterRsc -Name "Wi-Fi" -IPv4 -NoRestart -ErrorAction Stop'
    'Get-NetAdapterRsc -Name "Wi-Fi" | Format-List Name,IPv4Enabled,IPv4OperationalState'
)

$recovery | Set-Content $restoreFile -Encoding UTF8

function Run-Capture {
    param(
        [string]$Label,
        [string]$Destination
    )

    Write-Host "`nCapturing $Label for 20 seconds..."
    Write-Host "Generate HTTPS traffic during this capture."

    & $python $capture

    if ($LASTEXITCODE -ne 0) {
        throw "Capture failed: $Label"
    }

    if (-not (Test-Path $sourceReport)) {
        throw "Capture report missing."
    }

    Copy-Item $sourceReport $Destination -Force
}

$baseline = Join-Path $out "step121_rsc_enabled.json"
$disabled = Join-Path $out "step121_rsc_disabled.json"
$report = Join-Path $out "step121_rsc_experiment.json"

$restored = $false

try {
    Write-Host "`nPHASE 1 - RSC ENABLED"
    Run-Capture "RSC_ENABLED" $baseline

    Write-Host "`nPHASE 2 - DISABLING IPv4 RSC"

    Disable-NetAdapterRsc -Name "Wi-Fi" -IPv4 -NoRestart -ErrorAction Stop

    Start-Sleep -Seconds 3

    $state = Get-NetAdapterRsc -Name "Wi-Fi"

    if ($state.IPv4Enabled) {
        throw "IPv4 RSC did not disable."
    }

    Write-Host "`nPHASE 3 - RSC DISABLED"
    Run-Capture "RSC_DISABLED" $disabled

}
finally {
    Write-Host "`nPHASE 4 - RESTORING IPv4 RSC"

    try {
        Enable-NetAdapterRsc -Name "Wi-Fi" -IPv4 -NoRestart -ErrorAction Stop

        Start-Sleep -Seconds 3

        $state = Get-NetAdapterRsc -Name "Wi-Fi"
        $restored = [bool]$state.IPv4Enabled

        Write-Host "Restoration verified: $restored"

        if (-not $restored) {
            Write-Warning "Run recovery script: $restoreFile"
        }
    }
    catch {
        Write-Warning "Automatic restoration failed: $_"
        Write-Warning "Run recovery script: $restoreFile"
    }
}

if (-not $restored) {
    throw "RSC restoration not verified."
}

$a = Get-Content $baseline -Raw | ConvertFrom-Json
$b = Get-Content $disabled -Raw | ConvertFrom-Json

Write-Host "`n========================================================"
Write-Host "STEP 121 - RESULTS"
Write-Host "========================================================"

@(
    [pscustomobject]@{
        Metric = "TCP packets"
        Enabled = $a.tcp_packets
        Disabled = $b.tcp_packets
    }
    [pscustomobject]@{
        Metric = "Maximum TCP payload"
        Enabled = $a.max_tcp_payload
        Disabled = $b.max_tcp_payload
    }
    [pscustomobject]@{
        Metric = "Payloads > 1460"
        Enabled = $a.payloads_over_1460
        Disabled = $b.payloads_over_1460
    }
    [pscustomobject]@{
        Metric = "Payloads > 9000"
        Enabled = $a.payloads_over_9000
        Disabled = $b.payloads_over_9000
    }
) | Format-Table -AutoSize

@{
    step = 121
    restoration_verified = $restored
    enabled = $a
    disabled = $b
    production_modified = $false
} | ConvertTo-Json -Depth 10 |
    Set-Content $report -Encoding UTF8

Write-Host "`nSTEP 121 COMPLETE"
Write-Host "Report: $report"
Write-Host "Restoration verified: $restored"
