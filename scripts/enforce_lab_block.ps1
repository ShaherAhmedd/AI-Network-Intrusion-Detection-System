$ErrorActionPreference = "Stop"

$ruleName = "NIDPS-LAB-BLOCK-19216856101"
$taskName = "NIDPS-Lab-Firewall-Cleanup"

$cleanupScript = "C:\ProgramData\NIDPSLab\cleanup.ps1"

$sourceIP = "192.168.56.101"
$destinationIP = "192.168.56.1"
$interface = "Ethernet 2"
$port = 8765

$blockDuration = 60

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()

    $principal = New-Object Security.Principal.WindowsPrincipal(
        $identity
    )

    return $principal.IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator
    )
}

if (-not (Test-Administrator)) {
    throw "Administrator privileges required."
}

if (-not (Test-Path $cleanupScript)) {
    throw "Cleanup script not found."
}

if (Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue) {
    throw "Lab firewall rule already exists."
}

if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
    throw "Cleanup task already exists. Inspect it before proceeding."
}

Write-Host "PASS: Safety prerequisites verified."

$taskRegistered = $false
$ruleCreated = $false

try {
    $runAt = (Get-Date).AddSeconds($blockDuration)

    $action = New-ScheduledTaskAction `
        -Execute "powershell.exe" `
        -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$cleanupScript`""

    $trigger = New-ScheduledTaskTrigger -Once -At $runAt

    $principal = New-ScheduledTaskPrincipal `
        -UserId "SYSTEM" `
        -LogonType ServiceAccount `
        -RunLevel Highest

    $settings = New-ScheduledTaskSettingsSet `
        -StartWhenAvailable `
        -ExecutionTimeLimit (New-TimeSpan -Minutes 2)

    Register-ScheduledTask `
        -TaskName $taskName `
        -Action $action `
        -Trigger $trigger `
        -Principal $principal `
        -Settings $settings | Out-Null

    $taskRegistered = $true

    $taskInfo = Get-ScheduledTaskInfo -TaskName $taskName

    if (
        $taskInfo.NextRunTime -le (Get-Date).AddSeconds(30) -or
        $taskInfo.NextRunTime -gt (Get-Date).AddMinutes(3)
    ) {
        throw "Cleanup schedule verification failed."
    }

    Write-Host "PASS: Independent cleanup scheduled."
    Write-Host "Cleanup time: $($taskInfo.NextRunTime)"

    New-NetFirewallRule `
        -Name $ruleName `
        -DisplayName "NIDPS Lab Temporary Block" `
        -Direction Inbound `
        -Action Block `
        -Enabled True `
        -Profile Any `
        -Protocol TCP `
        -LocalAddress $destinationIP `
        -RemoteAddress $sourceIP `
        -LocalPort $port `
        -InterfaceAlias $interface | Out-Null

    $ruleCreated = $true

    $rule = Get-NetFirewallRule `
        -Name $ruleName `
        -ErrorAction Stop

    if (-not $rule -or $rule.Action -ne "Block") {
        throw "Firewall rule verification failed."
    }

    Write-Host "PASS: Restricted firewall rule created."
    Write-Host "Source: $sourceIP"
    Write-Host "Destination: ${destinationIP}:${port}"
    Write-Host "Interface: $interface"
    Write-Host "Automatic cleanup scheduled."
}
catch {
    $originalError = $_

    Write-Warning "Enforcement failed. Checking firewall safety."

    $existingRule = Get-NetFirewallRule `
        -Name $ruleName `
        -ErrorAction SilentlyContinue

    if ($existingRule) {
        try {
            Remove-NetFirewallRule `
                -Name $ruleName `
                -ErrorAction Stop
        }
        catch {
            Write-Warning "Immediate firewall removal failed."
        }
    }

    $remainingRule = Get-NetFirewallRule `
        -Name $ruleName `
        -ErrorAction SilentlyContinue

    if ($remainingRule) {
        Write-Warning "Firewall rule remains active."
        Write-Warning "Preserving the scheduled cleanup task."

        throw "Enforcement failed and firewall rule remains. Manual inspection required. Original error: $originalError"
    }

    Write-Host "PASS: No test firewall rule remains."

    if ($taskRegistered) {
        Unregister-ScheduledTask `
            -TaskName $taskName `
            -Confirm:$false `
            -ErrorAction SilentlyContinue
    }

    throw $originalError
}
